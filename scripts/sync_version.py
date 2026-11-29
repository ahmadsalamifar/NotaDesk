#!/usr/bin/env python3
"""Synchronize NotaDesk version across Cargo, Flutter, Portable Packer, and CI from root VERSION."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path


def read_version(root: Path) -> str:
    version_file = root / "VERSION"
    if not version_file.is_file():
        raise FileNotFoundError(f"VERSION file not found at {version_file}")
    version = version_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Invalid VERSION format '{version}'; expected X.Y.Z")
    return version


def replace_first(path: Path, pattern: str, replacement: str) -> bool:
    text = path.read_text(encoding="utf-8")
    updated, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count == 0:
        raise ValueError(f"Pattern '{pattern}' not found in {path}")
    if updated != text:
        path.write_text(updated, encoding="utf-8", newline="\n")
        return True
    return False


def update_cargo_lock_package(lock_path: Path, pkg_name: str, version: str) -> bool:
    text = lock_path.read_text(encoding="utf-8")
    pattern = rf'(\[\[package\]\]\r?\nname = "{re.escape(pkg_name)}"\r?\nversion = ")[^"]+(")'
    updated, count = re.subn(pattern, rf"\g<1>{version}\g<2>", text, count=1)
    if count == 0:
        raise ValueError(f"Package '{pkg_name}' not found in {lock_path}")
    if updated != text:
        lock_path.write_text(updated, encoding="utf-8", newline="\n")
        return True
    return False


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    version = read_version(root)

    replace_first(
        root / "Cargo.toml",
        r'^(name = "rustdesk"\r?\nversion = ")[^"]+(")',
        rf"\g<1>{version}\g<2>",
    )
    replace_first(
        root / "libs" / "portable" / "Cargo.toml",
        r'^(name = "rustdesk-portable-packer"\r?\nversion = ")[^"]+(")',
        rf"\g<1>{version}\g<2>",
    )

    pubspec_path = root / "flutter" / "pubspec.yaml"
    pubspec_text = pubspec_path.read_text(encoding="utf-8")
    match = re.search(r"^version:\s*[^\s+]+(?:\+(\d+))?", pubspec_text, flags=re.MULTILINE)
    if not match:
        raise ValueError(f"version field not found in {pubspec_path}")
    run_num = os.environ.get("GITHUB_RUN_NUMBER", "").strip()
    build_num = run_num if run_num.isdigit() else (match.group(1) or "1")
    replace_first(
        pubspec_path,
        r"^version:\s*.+$",
        f"version: {version}+{build_num}",
    )

    lock_path = root / "Cargo.lock"
    if lock_path.is_file():
        update_cargo_lock_package(lock_path, "rustdesk", version)
        update_cargo_lock_package(lock_path, "rustdesk-portable-packer", version)

    gh_output = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as f:
            f.write(f"version={version}\n")
            f.write(f"tag=v{version}\n")

    print(f"Synchronized NotaDesk version to {version} (build {build_num})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
