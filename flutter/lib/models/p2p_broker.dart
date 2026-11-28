import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Handles P2P direct discovery and broker interaction with Notaris WordPress backend.
/// Uses split-tunneling (`HttpClient.findProxy = DIRECT` + physical NIC source IP binding)
/// so discovery and dynamic server/key sync succeed even when a VPN or proxy is active.
class P2PBroker {
  static const String baseUrl = 'https://notaris.ir/wp-json/asar-negar/v1';
  static const String _legacyUpstreamKey =
      'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=';
  static const String _notarisAuthoritativeIp = '88.135.68.19';

  static const List<String> _vpnInterfaceKeywords = [
    'vpn',
    'virtual',
    'cisco',
    'anyconnect',
    'fortinet',
    'forticlient',
    'wireguard',
    'wintun',
    'tap',
    'tun',
    'kerio',
    'sangfor',
    'sophos',
    'checkpoint',
    'globalprotect',
    'palo alto',
    'openvpn',
    'pptp',
    'l2tp',
    'sstp',
    'hyper-v',
    'vethernet',
    'vmware',
    'virtualbox',
    'tailscale',
    'zerotier',
    'hamachi',
    'pdanet',
    'nordvpn',
    'surfshark',
    'expressvpn',
    'v2ray',
    'clash',
    'xray',
    'happ',
    'nekobox',
    'sing-box',
    'sabt',
    'ssaa',
    'miniport',
    'ras',
    'wsl',
    'docker',
  ];

  static String _lastRegisteredId = '';
  static DateTime? _lastRegisteredTime;

  /// Registers this machine's Desk ID and physical LAN IP to the Notaris WordPress broker.
  static Future<void> registerPresence(String deskId, {bool force = false}) async {
    final cleanId = deskId.replaceAll(' ', '').replaceAll('-', '').trim();
    if (cleanId.isEmpty || !RegExp(r'^\d{6,12}$').hasMatch(cleanId)) return;

    // Refresh before the 180s WordPress transient TTL expires (90s interval).
    if (!force &&
        _lastRegisteredId == cleanId &&
        _lastRegisteredTime != null &&
        DateTime.now().difference(_lastRegisteredTime!).inSeconds < 90) {
      return;
    }

    try {
      final localIp = await getPhysicalLocalIp();
      final bodyStr = jsonEncode({
        'desk_id': cleanId,
        'local_ip': localIp,
        'port': 21118,
      });
      final response = await _sendDirectRequest(
        method: 'POST',
        url: Uri.parse('$baseUrl/p2p/register'),
        localIp: localIp,
        headers: const {'Content-Type': 'application/json'},
        body: bodyStr,
      );

      if (response.statusCode == 200) {
        _lastRegisteredId = cleanId;
        _lastRegisteredTime = DateTime.now();
        debugPrint('P2PBroker registered ID: $cleanId, physical local: $localIp');
        final data = jsonDecode(response.body);
        if (data is Map) {
          await _syncDynamicServerConfig(
            relayServer: data['relay_server'] as String?,
            serverKey: data['server_key'] as String?,
          );
        }
      }
    } catch (e) {
      debugPrint('P2PBroker register notice: $e');
    }
  }

  /// Queries Notaris WordPress broker for peer's direct socket coordinates (target_address)
  /// and keeps server key/relay configuration synchronized.
  static Future<String?> lookupPeer(String targetId) async {
    final cleanId = targetId.replaceAll(' ', '').replaceAll('-', '').trim();
    if (!RegExp(r'^\d{6,12}$').hasMatch(cleanId)) {
      return null;
    }
    try {
      final localIp = await getPhysicalLocalIp();
      final url = Uri.parse('$baseUrl/p2p/lookup?desk_id=$cleanId');
      final response = await _sendDirectRequest(
        method: 'GET',
        url: url,
        localIp: localIp,
      );
      if (response.statusCode == 200) {
        final data = jsonDecode(response.body);
        if (data is Map && data['found'] == true && data['data'] != null) {
          final peerData = data['data'];
          if (peerData is Map) {
            await _syncDynamicServerConfig(
              relayServer: peerData['relay_server'] as String?,
              serverKey: peerData['server_key'] as String?,
            );
            final isSameNetwork = peerData['is_same_network'] == true;
            // Only use direct LAN target if both machines share the same public IP
            // and the peer's local IP is not a virtual/APIPA/VPN address.
            if (isSameNetwork) {
              final targetAddress = peerData['target_address'] as String?;
              if (targetAddress != null &&
                  targetAddress.isNotEmpty &&
                  !isVirtualOrApipaIp(targetAddress.split(':').first)) {
                return targetAddress;
              }
            }
          }
        }
      }
    } catch (e) {
      debugPrint('P2PBroker lookup notice: $e');
    }
    return null;
  }

  /// Applies relay host and server public key pushed by Notaris WordPress backend,
  /// purging any legacy RustDesk key.
  static Future<void> _syncDynamicServerConfig({
    String? relayServer,
    String? serverKey,
  }) async {
    try {
      final cleanRelay = (relayServer ?? '').trim();
      if (cleanRelay.isNotEmpty) {
        await bind.mainSetOption(
            key: 'custom-rendezvous-server', value: cleanRelay);
        await bind.mainSetOption(key: 'relay-server', value: cleanRelay);
      }
      if (serverKey != null) {
        final cleanKey = serverKey.trim();
        final currentKey = await bind.mainGetOption(key: 'key');
        if (cleanKey != currentKey || currentKey == _legacyUpstreamKey) {
          await bind.mainSetOption(key: 'key', value: cleanKey);
        }
      }
    } catch (e) {
      debugPrint('P2PBroker dynamic server sync notice: $e');
    }
  }

  /// Selects the active physical LAN IPv4 address, skipping VPN/TUN/WSL/Hyper-V/APIPA interfaces.
  static Future<String> getPhysicalLocalIp() async {
    try {
      final interfaces = await NetworkInterface.list(
        includeLoopback: false,
        type: InternetAddressType.IPv4,
      );
      String? fallbackLan;
      for (final iface in interfaces) {
        if (isVirtualInterfaceName(iface.name)) continue;
        for (final addr in iface.addresses) {
          if (addr.type != InternetAddressType.IPv4 || addr.isLoopback) {
            continue;
          }
          final ip = addr.address;
          if (isVirtualOrApipaIp(ip)) continue;
          if (ip.startsWith('192.168.') || ip.startsWith('10.')) {
            return ip;
          }
          fallbackLan ??= ip;
        }
      }
      if (fallbackLan != null) return fallbackLan;
    } catch (e) {
      debugPrint('P2PBroker interface enumeration notice: $e');
    }
    return '';
  }

  @visibleForTesting
  static bool isVirtualInterfaceName(String name) {
    final lower = name.toLowerCase();
    return _vpnInterfaceKeywords.any((kw) => lower.contains(kw));
  }

  @visibleForTesting
  static bool isVirtualOrApipaIp(String ip) {
    return ip.startsWith('169.254.') || ip.startsWith('198.18.') || ip.startsWith('198.19.');
  }

  static Future<({int statusCode, String body})> _sendDirectRequest({
    required String method,
    required Uri url,
    required String localIp,
    Map<String, String>? headers,
    String? body,
  }) async {
    final client = HttpClient();
    client.connectionTimeout = const Duration(seconds: 4);
    // Bypass any system HTTP/SOCKS proxy (e.g. V2Ray, Clash, Psiphon)
    client.findProxy = (_) => 'DIRECT';

    if (localIp.isNotEmpty) {
      final sourceAddr = InternetAddress.tryParse(localIp);
      if (sourceAddr != null) {
        client.connectionFactory = (Uri targetUri, String? _, int? __) async {
          final port = targetUri.hasPort
              ? targetUri.port
              : (targetUri.scheme == 'https' ? 443 : 80);
          InternetAddress? targetAddr;
          try {
            final resolved = await InternetAddress.lookup(targetUri.host)
                .timeout(const Duration(seconds: 2));
            for (final candidate in resolved) {
              if (candidate.type == InternetAddressType.IPv4 &&
                  !isVirtualOrApipaIp(candidate.address)) {
                targetAddr = candidate;
                break;
              }
            }
          } catch (e) {
            debugPrint('P2PBroker DNS lookup fallback notice: $e');
          }

          if (targetAddr == null && targetUri.host.toLowerCase() == 'notaris.ir') {
            targetAddr = InternetAddress(_notarisAuthoritativeIp);
          }

          if (targetAddr != null) {
            try {
              return await Socket.startConnect(
                targetAddr,
                port,
                sourceAddress: sourceAddr,
              );
            } catch (e) {
              debugPrint('P2PBroker source-bound connect fallback notice: $e');
              // Fall back to default OS routing if source-bound connect fails
            }
          }
          return Socket.startConnect(targetUri.host, port);
        };
      }
    }

    try {
      final req = await client
          .openUrl(method, url)
          .timeout(const Duration(seconds: 4));
      if (headers != null) {
        headers.forEach((k, v) => req.headers.set(k, v));
      }
      if (body != null) {
        req.add(utf8.encode(body));
      }
      final res = await req.close().timeout(const Duration(seconds: 4));
      final respBody = await utf8.decodeStream(res).timeout(const Duration(seconds: 4));
      return (statusCode: res.statusCode, body: respBody);
    } finally {
      client.close(force: true);
    }
  }
}
