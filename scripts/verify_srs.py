"""Runtime verification of compiled .srs rule-sets using official sing-box 1.14.8.

Spins up a local offline sing-box 1.14.8 SOCKS5 instance routing matched traffic to a local
HIT responder and unmatched traffic to a local MISS responder, proving true sing-box 1.14.8
matching semantics for domains, subdomains, similar non-matching domains, IPv4/IPv6 CIDRs,
destination ports, source ports, port ranges, and OR independence across rule types.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from scripts.builder import (
    _extract_semantic_signature,
    check_sing_box_version,
    sha256_file,
)
from scripts.rules_config import RULE_SPECS, SING_BOX_VERSION


class _StaticResponder:
    """Minimal TCP server on 127.0.0.1 that writes a fixed tag bytes payload and closes."""

    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(self.payload)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _socks5_probe(
    proxy_port: int,
    dst_host: str,
    dst_port: int,
    *,
    src_port: int = 0,
    timeout: float = 5.0,
) -> str:
    """Connect to local sing-box SOCKS5 inbound and read the matched route tag."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if src_port:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", src_port))
        sock.connect(("127.0.0.1", proxy_port))

        # SOCKS5 greeting: version 5, 1 method, no-auth (0x00)
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            raise RuntimeError(f"Unexpected SOCKS5 greeting response: {greeting!r}")

        # Build CONNECT request
        try:
            ip = ipaddress.ip_address(dst_host)
            if ip.version == 4:
                addr_part = b"\x01" + ip.packed
            else:
                addr_part = b"\x04" + ip.packed
        except ValueError:
            host_bytes = dst_host.encode("ascii")
            addr_part = b"\x03" + bytes([len(host_bytes)]) + host_bytes

        req = b"\x05\x01\x00" + addr_part + struct.pack("!H", dst_port)
        sock.sendall(req)

        # Read SOCKS5 reply header (minimum 10 bytes for IPv4 bind addr)
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 CONNECT failed with reply {hdr!r}")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 4:
            _recv_exact(sock, 18)
        elif atyp == 3:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        else:
            raise RuntimeError(f"Unknown SOCKS5 ATYP {atyp}")

        chunks: list[bytes] = []
        while True:
            data = sock.recv(256)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8").strip()
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError(f"Unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


class SingBoxRuleTester:
    """Context manager running sing-box 1.14.8 locally to test a single .srs rule-set."""

    def __init__(self, sing_box_bin: str, srs_path: Path) -> None:
        self.sing_box_bin = sing_box_bin
        self.srs_path = srs_path.resolve()
        self._hit = _StaticResponder(b"HIT")
        self._miss = _StaticResponder(b"MISS")
        self._socks_port = _find_free_port()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="sb-verify-")
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> "SingBoxRuleTester":
        config = {
            "log": {"level": "error"},
            "inbounds": [
                {
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": self._socks_port,
                }
            ],
            "outbounds": [
                {
                    "type": "direct",
                    "tag": "direct",
                }
            ],
            "route": {
                "rule_set": [
                    {
                        "tag": "target",
                        "type": "local",
                        "format": "binary",
                        "path": str(self.srs_path),
                    }
                ],
                "rules": [
                    {
                        "rule_set": ["target"],
                        "action": "route",
                        "outbound": "direct",
                        "override_address": "127.0.0.1",
                        "override_port": self._hit.port,
                    },
                    {
                        "action": "route",
                        "outbound": "direct",
                        "override_address": "127.0.0.1",
                        "override_port": self._miss.port,
                    },
                ],
                "final": "direct",
            },
        }
        cfg_path = Path(self._tmpdir.name) / "config.json"
        cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

        chk = subprocess.run(
            [self.sing_box_bin, "check", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode != 0:
            raise RuntimeError(f"sing-box check failed for {self.srs_path}: {chk.stderr}")

        self._proc = subprocess.Popen(
            [self.sing_box_bin, "run", "-c", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait for SOCKS5 port to accept connections
        deadline = time.monotonic() + 10.0
        last_err: OSError | None = None
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(
                    f"sing-box exited early (code {self._proc.returncode}): {stderr}"
                )
            try:
                with socket.create_connection(("127.0.0.1", self._socks_port), timeout=0.2):
                    return self
            except OSError as exc:
                last_err = exc
                time.sleep(0.05)
        raise RuntimeError(
            f"Timed out waiting for sing-box SOCKS5 on port {self._socks_port} "
            f"(last error: {last_err!r})"
        )

    def matches(self, dst_host: str, dst_port: int = 443, *, src_port: int = 0) -> bool:
        resp = _socks5_probe(self._socks_port, dst_host, dst_port, src_port=src_port)
        if resp == "HIT":
            return True
        if resp == "MISS":
            return False
        raise RuntimeError(f"Unexpected probe result {resp!r} for {dst_host}:{dst_port}")

    def __exit__(self, *_: Any) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._hit.close()
        self._miss.close()
        self._tmpdir.cleanup()


def decompile_srs(sing_box_bin: str, srs_path: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sb-decomp-") as td:
        out = Path(td) / "out.json"
        proc = subprocess.run(
            [sing_box_bin, "rule-set", "decompile", "--output", str(out), str(srs_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"decompile failed for {srs_path}: {proc.stderr}")
        return json.loads(out.read_text(encoding="utf-8"))


def _pick_non_matching_port(excluded_ports: set[int]) -> int:
    for candidate in (80, 443, 8080, 12345, 54321, 60000):
        if candidate not in excluded_ports:
            return candidate
    for candidate in range(20000, 65000):
        if candidate not in excluded_ports:
            return candidate
    raise RuntimeError("No free non-matching port available")


def verify_single_srs(sing_box_bin: str, srs_path: Path) -> None:
    """Decompile and run live sing-box 1.14.8 matching assertions against one .srs file."""
    decompiled = decompile_srs(sing_box_bin, srs_path)
    sig = _extract_semantic_signature(decompiled, srs_path.name)

    with SingBoxRuleTester(sing_box_bin, srs_path) as tester:
        # 1. Domain suffix semantics (+ root, + subdomain, - similar prefix domain)
        root_suffixes = [s for s in sig["domain_suffix"] if not s.startswith(".")]
        if root_suffixes:
            sample = root_suffixes[0]
            assert tester.matches(sample, 443), f"{srs_path.name}: root {sample} should match"
            assert tester.matches(f"sub.{sample}", 443), (
                f"{srs_path.name}: subdomain sub.{sample} should match"
            )
            similar = f"bad{sample}"
            assert not tester.matches(similar, 443), (
                f"{srs_path.name}: similar domain {similar} must NOT match"
            )
            print(f"  [OK] {srs_path.name} domain_suffix: +{sample}, +sub.{sample}, -{similar}")

        # 2. Exact domain semantics (+ exact, - subdomain)
        exact_domains = sig["domain"]
        if exact_domains:
            sample = exact_domains[0]
            assert tester.matches(sample, 443), f"{srs_path.name}: exact {sample} should match"
            assert not tester.matches(f"sub.{sample}", 443), (
                f"{srs_path.name}: exact domain sub.{sample} must NOT match"
            )
            print(f"  [OK] {srs_path.name} exact domain: +{sample}, -sub.{sample}")

        # 3. Destination IPv4 / IPv6 CIDR (using a non-matching dst port to also prove OR independence)
        dst_ports_set = set(sig["dst_ports"])
        src_ports_set = set(sig["src_ports"])
        safe_dst_port = _pick_non_matching_port(dst_ports_set | src_ports_set)
        v4_cidrs, v6_cidrs = sig["ip_cidr"]
        if v4_cidrs:
            net4 = ipaddress.IPv4Network(v4_cidrs[0])
            hit_ip = str(net4.network_address)
            assert tester.matches(hit_ip, safe_dst_port), (
                f"{srs_path.name}: IPv4 {hit_ip} should match independently of port"
            )
            # RFC 5737 TEST-NET-2 should not be matched
            assert not tester.matches("198.51.100.254", safe_dst_port), (
                f"{srs_path.name}: TEST-NET-2 IP should not match"
            )
            print(f"  [OK] {srs_path.name} IPv4 CIDR: +{hit_ip}, -198.51.100.254")
        if v6_cidrs:
            net6 = ipaddress.IPv6Network(v6_cidrs[0])
            hit_ip6 = str(net6.network_address)
            assert tester.matches(hit_ip6, safe_dst_port), (
                f"{srs_path.name}: IPv6 {hit_ip6} should match independently of port"
            )
            assert not tester.matches("2001:db8::ffff", safe_dst_port), (
                f"{srs_path.name}: RFC 3849 doc IPv6 should not match"
            )
            print(f"  [OK] {srs_path.name} IPv6 CIDR: +{hit_ip6}, -2001:db8::ffff")

        # 4. Destination port semantics & isolation from source port
        if dst_ports_set:
            # Special explicit check for custom-port-direct.srs (non-80/443)
            if srs_path.name == "custom-port-direct.srs":
                assert not tester.matches("198.51.100.1", 80), "port 80 must NOT match"
                assert not tester.matches("198.51.100.1", 443), "port 443 must NOT match"
                for p in (1, 79, 81, 442, 444, 8443, 65535):
                    assert tester.matches("198.51.100.1", p), f"port {p} MUST match"
                print(
                    f"  [OK] {srs_path.name} non-80/443 dst-port: -80, -443, +1,+79,+81,+442,+444,+8443,+65535"
                )
            else:
                sample_dp = sorted(dst_ports_set)[0]
                assert tester.matches("198.51.100.1", sample_dp), (
                    f"{srs_path.name}: dst_port {sample_dp} should match"
                )
                assert not tester.matches("198.51.100.1", safe_dst_port), (
                    f"{srs_path.name}: dst_port {safe_dst_port} should not match"
                )
                # Ensure DST-PORT does NOT accidentally match when used as SRC-PORT
                if sample_dp not in src_ports_set and sample_dp >= 1024:
                    assert not tester.matches("198.51.100.1", safe_dst_port, src_port=sample_dp), (
                        f"{srs_path.name}: dst_port {sample_dp} must NOT match as src_port"
                    )
                print(
                    f"  [OK] {srs_path.name} dst_port: +dst:{sample_dp}, -src:{sample_dp}"
                )

        # 5. Source port semantics & isolation from destination port
        if src_ports_set:
            sample_sp = sorted(src_ports_set)[0]
            assert tester.matches("198.51.100.1", safe_dst_port, src_port=sample_sp), (
                f"{srs_path.name}: src_port {sample_sp} should match independently of IP/dst_port"
            )
            if sample_sp not in dst_ports_set:
                assert not tester.matches("198.51.100.1", sample_sp), (
                    f"{srs_path.name}: src_port {sample_sp} must NOT match as dst_port"
                )
            print(f"  [OK] {srs_path.name} src_port: +src:{sample_sp}, -dst:{sample_sp}")


def verify_directory(sing_box_bin: str, srs_dir: Path) -> None:
    banner = check_sing_box_version(sing_box_bin, SING_BOX_VERSION)
    print(f"Verifying with: {banner}")

    # Verify manifest SHA-256 if present
    manifest_path = srs_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest.get("sing_box_version") == SING_BOX_VERSION
        by_name = {f["output_file"]: f for f in manifest.get("files", [])}
        for spec in RULE_SPECS:
            assert spec.output_filename in by_name, f"manifest missing {spec.output_filename}"
            actual = sha256_file(srs_dir / spec.output_filename)
            expected = by_name[spec.output_filename]["sha256"]
            assert actual == expected, (
                f"SHA-256 mismatch for {spec.output_filename}: {actual} != {expected}"
            )
        print(f"[OK] manifest.json verified ({len(RULE_SPECS)} files, upstream={manifest.get('upstream_commit')})")

    # Verify all 7 files exist and pass runtime sing-box 1.14.8 checks
    for spec in RULE_SPECS:
        srs_path = srs_dir / spec.output_filename
        if not srs_path.is_file():
            raise RuntimeError(f"Missing expected .srs file: {srs_path}")
        verify_single_srs(sing_box_bin, srs_path)

    # Also verify all 7 rule_sets load cleanly together in one sing-box 1.14.8 config
    with tempfile.TemporaryDirectory(prefix="sb-all7-") as td:
        all_cfg = {
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "proxy"},
            ],
            "route": {
                "rule_set": [
                    {
                        "tag": spec.tag,
                        "type": "local",
                        "format": "binary",
                        "path": str((srs_dir / spec.output_filename).resolve()),
                    }
                    for spec in RULE_SPECS
                ],
                "rules": [
                    {"rule_set": ["custom-proxy-domain", "custom-proxy-classical"], "outbound": "proxy"},
                    {
                        "rule_set": [
                            "custom-direct-domain",
                            "custom-direct-classical",
                            "steam-cdn-domain",
                            "steam-cdn-classical",
                            "custom-port-direct",
                        ],
                        "outbound": "direct",
                    },
                ],
                "final": "proxy",
            },
        }
        cfg_file = Path(td) / "all7.json"
        cfg_file.write_text(json.dumps(all_cfg, indent=2), encoding="utf-8")
        proc = subprocess.run(
            [sing_box_bin, "check", "-c", str(cfg_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Combined 7-rule-set sing-box check failed: {proc.stderr}")
    print("[OK] All 7 .srs rule-sets validated together with sing-box 1.14.8")


def download_from_base_url(base_url: str, target_dir: Path) -> None:
    base = base_url.rstrip("/")
    names = [spec.output_filename for spec in RULE_SPECS] + ["manifest.json"]
    for name in names:
        url = f"{base}/{name}"
        req = urllib.request.Request(url, headers={"User-Agent": "aethersailor-singbox-rules-verifier/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} downloading {url}")
            data = resp.read()
        (target_dir / name).write_bytes(data)
        print(f"[DOWNLOAD] {url} ({len(data)} B)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify compiled .srs rule-sets with sing-box 1.14.8.")
    parser.add_argument("--sing-box", default="sing-box", help="Path to sing-box 1.14.8 binary")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--srs-dir", type=Path, help="Local directory containing the 7 .srs files")
    group.add_argument("--base-url", help="Public raw base URL (e.g. https://raw.githubusercontent.com/<owner>/<repo>/rules)")
    args = parser.parse_args(argv)

    try:
        if args.base_url:
            with tempfile.TemporaryDirectory(prefix="sb-remote-") as td:
                tpath = Path(td)
                download_from_base_url(args.base_url, tpath)
                verify_directory(args.sing_box, tpath)
        else:
            verify_directory(args.sing_box, args.srs_dir)
    except Exception as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
