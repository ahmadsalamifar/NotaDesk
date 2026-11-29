use crate::ResultType;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicU16, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use tokio::net::TcpSocket;

const ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(3);
const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const AUTHORITATIVE_NOTARIS_IP: Ipv4Addr = Ipv4Addr::new(88, 135, 68, 19);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalEndpoint {
    pub ip: Ipv4Addr,
    pub if_index: u32,
}

#[derive(Debug, Clone, Copy)]
struct CachedEndpoint {
    endpoint: Option<PhysicalEndpoint>,
    fetched_at: Instant,
}

static ENDPOINT_CACHE: Mutex<Option<CachedEndpoint>> = Mutex::new(None);
static DNS_TX_ID: AtomicU16 = AtomicU16::new(0x4E54);

const VIRTUAL_ADAPTER_KEYWORDS: &[&str] = &[
    "vpn",
    "wireguard",
    "wg",
    "tun",
    "tap",
    "wintun",
    "xray",
    "sing-box",
    "singbox",
    "v2ray",
    "clash",
    "mihomo",
    "nekobox",
    "nekoray",
    "happ",
    "outline",
    "shadowsocks",
    "kerio",
    "cisco",
    "anyconnect",
    "fortinet",
    "openvpn",
    "nordlynx",
    "proton",
    "tailscale",
    "zerotier",
    "hamachi",
    "vmware",
    "virtualbox",
    "hyper-v",
    "vethernet",
    "wsl",
    "loopback",
    "pseudo",
    "teredo",
    "isatap",
    "6to4",
    "wan miniport",
    "pppoe",
    "l2tp",
    "pptp",
    "sstp",
    "ssaa",
    "smartvpn",
];

pub fn is_virtual_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_ADAPTER_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

pub fn is_fake_or_apipa_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 198.18.0.0/15 (RFC 2544 benchmark range commonly used as FakeIP by xray/sing-box/clash)
    let is_fake_ip = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    // 169.254.0.0/16 APIPA
    let is_apipa = octets[0] == 169 && octets[1] == 254;
    ip.is_loopback() || ip.is_unspecified() || is_fake_ip || is_apipa
}

pub fn is_non_loopback_ipv4(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

pub fn discover_physical_ipv4_endpoint() -> Option<PhysicalEndpoint> {
    if let Ok(guard) = ENDPOINT_CACHE.lock() {
        if let Some(cached) = *guard {
            if cached.fetched_at.elapsed() < ENDPOINT_CACHE_TTL {
                return cached.endpoint;
            }
        }
    }

    let discovered = discover_physical_ipv4_endpoint_uncached();
    if let Ok(mut guard) = ENDPOINT_CACHE.lock() {
        *guard = Some(CachedEndpoint {
            endpoint: discovered,
            fetched_at: Instant::now(),
        });
    }
    discovered
}

#[cfg(target_os = "windows")]
fn discover_physical_ipv4_endpoint_uncached() -> Option<PhysicalEndpoint> {
    use std::ptr::null_mut;
    use winapi::shared::winerror::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use winapi::shared::ws2def::{AF_INET, SOCKADDR_IN};
    use winapi::um::iphlpapi::GetAdaptersAddresses;
    use winapi::um::iptypes::{GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH};

    const IF_OPER_STATUS_UP: u32 = 1;
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;

    let flags = GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 32 * 1024;
    let mut buffer: Vec<u8> = vec![0; size as usize];

    let ret = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            null_mut(),
            buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if ret == ERROR_BUFFER_OVERFLOW {
        buffer.resize(size as usize, 0);
        let ret2 = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                null_mut(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if ret2 != ERROR_SUCCESS {
            return None;
        }
    } else if ret != ERROR_SUCCESS {
        return None;
    }

    let mut best_with_gateway: Option<(u32, PhysicalEndpoint)> = None;
    let mut best_without_gateway: Option<(u32, PhysicalEndpoint)> = None;

    let mut ptr = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        ptr = adapter.Next;

        if adapter.OperStatus != IF_OPER_STATUS_UP {
            continue;
        }
        if adapter.IfType != IF_TYPE_ETHERNET_CSMACD && adapter.IfType != IF_TYPE_IEEE80211 {
            continue;
        }

        let friendly = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
        let desc = unsafe { wide_ptr_to_string(adapter.Description) };
        if is_virtual_adapter_name(&friendly) || is_virtual_adapter_name(&desc) {
            continue;
        }

        let if_index = unsafe { adapter.u.s().IfIndex };
        if if_index == 0 {
            continue;
        }

        let mut unicast_ip: Option<Ipv4Addr> = None;
        let mut u_ptr = adapter.FirstUnicastAddress;
        while !u_ptr.is_null() {
            let u = unsafe { &*u_ptr };
            u_ptr = u.Next;
            let sa = u.Address.lpSockaddr;
            if !sa.is_null() && unsafe { (*sa).sa_family as i32 } == AF_INET {
                let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                let ip = Ipv4Addr::from(u32::from_be(unsafe { *sin.sin_addr.S_un.S_addr() }));
                if !is_fake_or_apipa_ipv4(ip) {
                    unicast_ip = Some(ip);
                    break;
                }
            }
        }

        let Some(ip) = unicast_ip else {
            continue;
        };

        let has_gateway = !adapter.FirstGatewayAddress.is_null();
        // Prefer Ethernet (metric boost 0) over Wi-Fi (metric boost 10), then lower Ipv4Metric.
        let type_penalty = if adapter.IfType == IF_TYPE_ETHERNET_CSMACD {
            0
        } else {
            10
        };
        let score = adapter.Ipv4Metric.saturating_add(type_penalty);
        let ep = PhysicalEndpoint { ip, if_index };

        if has_gateway {
            if best_with_gateway.map_or(true, |(best_score, _)| score < best_score) {
                best_with_gateway = Some((score, ep));
            }
        } else if best_without_gateway.map_or(true, |(best_score, _)| score < best_score) {
            best_without_gateway = Some((score, ep));
        }
    }

    let chosen = best_with_gateway
        .or(best_without_gateway)
        .map(|(_, ep)| ep);
    if let Some(ep) = chosen {
        log::info!(
            "Split-tunnel selected physical IPv4 endpoint: {} (if_index={})",
            ep.ip,
            ep.if_index
        );
    } else {
        log::warn!("Split-tunnel could not find an active physical IPv4 adapter");
    }
    chosen
}

#[cfg(target_os = "windows")]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(not(target_os = "windows"))]
fn discover_physical_ipv4_endpoint_uncached() -> Option<PhysicalEndpoint> {
    // Non-Windows platforms: discover local outbound IPv4 via socket connect heuristic if non-virtual.
    None
}

#[cfg(target_os = "windows")]
fn apply_ip_unicast_if_raw(sock_fd: usize, if_index: u32) -> std::io::Result<()> {
    use std::os::raw::{c_char, c_int};

    const IPPROTO_IP: c_int = 0;
    const IP_UNICAST_IF: c_int = 31;

    extern "system" {
        fn setsockopt(
            s: usize,
            level: c_int,
            optname: c_int,
            optval: *const c_char,
            optlen: c_int,
        ) -> c_int;
    }

    let optval: u32 = if_index.to_be();
    let res = unsafe {
        setsockopt(
            sock_fd,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&optval as *const u32) as *const c_char,
            std::mem::size_of::<u32>() as c_int,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "windows")]
pub fn bind_tcp_socket_to_physical(
    socket: &TcpSocket,
    ep: PhysicalEndpoint,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    apply_ip_unicast_if_raw(socket.as_raw_socket() as usize, ep.if_index)?;
    socket.bind(SocketAddr::new(IpAddr::V4(ep.ip), 0))
}

#[cfg(not(target_os = "windows"))]
pub fn bind_tcp_socket_to_physical(
    socket: &TcpSocket,
    ep: PhysicalEndpoint,
) -> std::io::Result<()> {
    socket.bind(SocketAddr::new(IpAddr::V4(ep.ip), 0))
}

#[cfg(target_os = "windows")]
pub fn bind_socket2_to_physical(
    socket: &socket2::Socket,
    ep: PhysicalEndpoint,
    local_port: u16,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    apply_ip_unicast_if_raw(socket.as_raw_socket() as usize, ep.if_index)?;
    let addr: socket2::SockAddr = SocketAddr::new(IpAddr::V4(ep.ip), local_port).into();
    socket.bind(&addr)
}

#[cfg(not(target_os = "windows"))]
pub fn bind_socket2_to_physical(
    socket: &socket2::Socket,
    ep: PhysicalEndpoint,
    local_port: u16,
) -> std::io::Result<()> {
    let addr: socket2::SockAddr = SocketAddr::new(IpAddr::V4(ep.ip), local_port).into();
    socket.bind(&addr)
}

#[cfg(target_os = "windows")]
pub fn bind_std_udp_to_physical(
    socket: &UdpSocket,
    ep: PhysicalEndpoint,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    apply_ip_unicast_if_raw(socket.as_raw_socket() as usize, ep.if_index)
}

#[cfg(not(target_os = "windows"))]
pub fn bind_std_udp_to_physical(
    _socket: &UdpSocket,
    _ep: PhysicalEndpoint,
) -> std::io::Result<()> {
    Ok(())
}

pub async fn new_physical_udp_socket(
    remote: SocketAddr,
) -> ResultType<(tokio::net::UdpSocket, SocketAddr)> {
    if is_non_loopback_ipv4(remote).is_some() {
        if let Some(ep) = discover_physical_ipv4_endpoint() {
            if let Ok(std_sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(ep.ip), 0)) {
                if bind_std_udp_to_physical(&std_sock, ep).is_ok()
                    && std_sock.set_nonblocking(true).is_ok()
                {
                    if let Ok(tokio_sock) = tokio::net::UdpSocket::from_std(std_sock) {
                        let local = tokio_sock.local_addr()?;
                        return Ok((tokio_sock, local));
                    }
                }
            }
        }
    }

    let fallback_local = crate::config::Config::get_any_listen_addr(remote.is_ipv4());
    let sock = tokio::net::UdpSocket::bind(fallback_local).await?;
    let local = sock.local_addr()?;
    Ok((sock, local))
}

pub async fn resolve_host_bypassing_vpn(target: &str) -> ResultType<Vec<SocketAddr>> {
    let (host, port) = split_host_port(target)?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut resolved = Vec::new();
    let is_notaris_host = is_notaris_domain(&host);

    if let Some(ep) = discover_physical_ipv4_endpoint() {
        for dns_server in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            if let Some(ips) = query_dns_a_over_physical(&host, dns_server, ep).await {
                for ip in ips {
                    if !is_fake_or_apipa_ipv4(ip) {
                        resolved.push(SocketAddr::new(IpAddr::V4(ip), port));
                    }
                }
                if !resolved.is_empty() {
                    break;
                }
            }
        }
    }

    if resolved.is_empty() {
        log::warn!("Split-tunnel physical DNS failed for {host}; falling back to OS lookup_host");
        if let Ok(addrs) = tokio::net::lookup_host(target).await {
            for addr in addrs {
                match addr.ip() {
                    IpAddr::V4(ip) if is_fake_or_apipa_ipv4(ip) => {
                        log::warn!("Split-tunnel rejected FakeIP/APIPA from OS DNS: {ip}");
                        continue;
                    }
                    _ => resolved.push(addr),
                }
            }
        }
    }

    if is_notaris_host {
        let auth_addr = SocketAddr::new(IpAddr::V4(AUTHORITATIVE_NOTARIS_IP), port);
        if !resolved.contains(&auth_addr) {
            resolved.push(auth_addr);
        }
    }

    if resolved.is_empty() {
        log::error!("Split-tunnel failed to resolve {target} (no non-FakeIP addresses)");
        anyhow::bail!("Failed to resolve {target} (no non-FakeIP addresses)");
    }

    log::info!("Split-tunnel resolved {target} -> {:?}", resolved);
    Ok(resolved)
}

fn is_notaris_domain(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "notaris.ir" || h.ends_with(".notaris.ir")
}

fn split_host_port(target: &str) -> ResultType<(String, u16)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once("]:") {
            let port: u16 = port_part.parse()?;
            return Ok((host.to_string(), port));
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port: u16 = port_str.parse()?;
        return Ok((host.to_string(), port));
    }
    anyhow::bail!("Invalid host:port target: {target}");
}

async fn query_dns_a_over_physical(
    host: &str,
    dns_server: Ipv4Addr,
    ep: PhysicalEndpoint,
) -> Option<Vec<Ipv4Addr>> {
    let tx_id = DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let packet = build_dns_a_query(host, tx_id)?;
    let std_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(ep.ip), 0)).ok()?;
    bind_std_udp_to_physical(&std_sock, ep).ok()?;
    std_sock.set_nonblocking(true).ok()?;
    let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
    let dns_addr = SocketAddr::new(IpAddr::V4(dns_server), 53);

    tokio::time::timeout(DNS_PROBE_TIMEOUT, sock.send_to(&packet, dns_addr))
        .await
        .ok()?
        .ok()?;

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(DNS_PROBE_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;

    parse_dns_a_response(&buf[..len], tx_id)
}

fn build_dns_a_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Some(pkt)
}

fn parse_dns_a_response(buf: &[u8], expected_tx_id: u16) -> Option<Vec<Ipv4Addr>> {
    if buf.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != expected_tx_id {
        return None;
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos = pos.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > buf.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            ips.push(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ));
        }
        pos += rdlength;
    }

    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < buf.len() && steps < 128 {
        steps += 1;
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return pos.checked_add(2);
        }
        pos = pos.checked_add(1 + (len as usize))?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_virtual_adapter_detection() {
        assert!(is_virtual_adapter_name("happ-xray"));
        assert!(is_virtual_adapter_name("Sing-Box TUN"));
        assert!(is_virtual_adapter_name("Wintun Userspace Tunnel"));
        assert!(is_virtual_adapter_name("Kerio Control VPN Adapter"));
        assert!(is_virtual_adapter_name("vEthernet (Default Switch)"));
        assert!(!is_virtual_adapter_name("Ethernet"));
        assert!(!is_virtual_adapter_name("Wi-Fi"));
        assert!(!is_virtual_adapter_name("Realtek PCIe GbE Family Controller"));
    }

    #[test]
    fn test_fake_and_apipa_ipv4_detection() {
        assert!(is_fake_or_apipa_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_or_apipa_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(is_fake_or_apipa_ipv4(Ipv4Addr::new(169, 254, 12, 34)));
        assert!(is_fake_or_apipa_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_fake_or_apipa_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_fake_or_apipa_ipv4(Ipv4Addr::new(88, 135, 68, 19)));
    }

    #[test]
    fn test_dns_a_query_and_response_parser() {
        let query = build_dns_a_query("notaris.ir", 0x1234).expect("valid domain");
        assert_eq!(&query[0..2], &[0x12, 0x34]);

        // Synthetic DNS response with 1 question (notaris.ir) and 1 A record (88.135.68.19)
        let mut resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        resp.extend_from_slice(&query[12..]);
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 88, 135, 68,
            19,
        ]);

        let parsed = parse_dns_a_response(&resp, 0x1234).expect("parsed A record");
        assert_eq!(parsed, vec![Ipv4Addr::new(88, 135, 68, 19)]);
    }
}
