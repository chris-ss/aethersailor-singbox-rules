"""End-to-end semantic tests executed against the real sing-box 1.14.8 binary."""

from __future__ import annotations

import json
import re
import socket
import subprocess
import time
from contextlib import ExitStack
import os
import shutil
from pathlib import Path

import pytest

from scripts.builder import build_all, compile_and_verify_rule, main as builder_main
from scripts.converter import RuleConversionError, convert_classical_yaml, convert_domain_yaml
from scripts.rules_config import RULE_SPECS, RuleSpec
from scripts.verify_srs import SingBoxRuleTester, verify_directory, verify_single_srs


def _get_sing_box_bin() -> str:
    env_bin = os.environ.get("SING_BOX_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("sing-box")
    if found:
        return found
    pytest.skip("sing-box binary not available (set SING_BOX_BIN to run E2E tests)")


def test_domain_matching_semantics_with_sing_box(tmp_path: Path) -> None:
    sing_box = _get_sing_box_bin()
    yaml_text = """
payload:
  - 'exact.example.com'
  - '+.example.org'
  - '.subonly.test'
"""
    spec = RuleSpec("Test_Domain.yaml", "test-domain.srs", "domain", "test")
    conv = convert_domain_yaml(yaml_text, "rule/Test_Domain.yaml")

    source_dir = tmp_path / "source"
    dist_dir = tmp_path / "dist"
    decomp_dir = tmp_path / "decomp"
    for d in (source_dir, dist_dir, decomp_dir):
        d.mkdir()

    compile_and_verify_rule(sing_box, spec, conv, source_dir, dist_dir, decomp_dir)

    with SingBoxRuleTester(sing_box, dist_dir / spec.output_filename) as tester:
        # Exact domain
        assert tester.matches("exact.example.com", 443) is True
        assert tester.matches("sub.exact.example.com", 443) is False
        assert tester.matches("badexact.example.com", 443) is False

        # +.example.org covers root and subdomains, NEVER badexample.org
        assert tester.matches("example.org", 443) is True
        assert tester.matches("a.example.org", 443) is True
        assert tester.matches("a.b.example.org", 443) is True
        assert tester.matches("badexample.org", 443) is False
        assert tester.matches("example.org.evil.com", 443) is False

        # .subonly.test covers subdomains ONLY, not root
        assert tester.matches("subonly.test", 443) is False
        assert tester.matches("a.subonly.test", 443) is True
        assert tester.matches("badsubonly.test", 443) is False


def test_classical_or_semantics_and_port_direction_with_sing_box(tmp_path: Path) -> None:
    sing_box = _get_sing_box_bin()
    yaml_text = """
payload:
  - DST-PORT,7844
  - SRC-PORT,41641
  - IP-CIDR,203.0.113.10/32,no-resolve
  - IP-CIDR6,2001:db8:abcd::/48,no-resolve
"""
    spec = RuleSpec("Test_Classical.yaml", "test-classical.srs", "classical", "test")
    conv = convert_classical_yaml(yaml_text, "rule/Test_Classical.yaml")

    source_dir = tmp_path / "source"
    dist_dir = tmp_path / "dist"
    decomp_dir = tmp_path / "decomp"
    for d in (source_dir, dist_dir, decomp_dir):
        d.mkdir()

    compile_and_verify_rule(sing_box, spec, conv, source_dir, dist_dir, decomp_dir)

    with SingBoxRuleTester(sing_box, dist_dir / spec.output_filename) as tester:
        # Each rule matches INDEPENDENTLY (OR semantics, never AND)
        assert tester.matches("203.0.113.10", 80) is True
        assert tester.matches("203.0.113.11", 80) is False
        assert tester.matches("2001:db8:abcd::1", 80) is True
        assert tester.matches("2001:db8:ffff::1", 80) is False

        # DST-PORT 7844 matches destination port only, NOT source port
        assert tester.matches("198.51.100.1", 7844) is True
        assert tester.matches("198.51.100.1", 80, src_port=7844) is False

        # SRC-PORT 41641 matches source port only, NOT destination port
        assert tester.matches("198.51.100.1", 80, src_port=41641) is True
        assert tester.matches("198.51.100.1", 41641) is False

        # Non-matching connection
        assert tester.matches("198.51.100.1", 443) is False


def test_non_80_443_port_direct_with_sing_box(tmp_path: Path) -> None:
    sing_box = _get_sing_box_bin()
    yaml_text = """
payload:
  - DST-PORT,1-79
  - DST-PORT,81-442
  - DST-PORT,444-65535
"""
    spec = RuleSpec("Custom_Port_Direct.yaml", "custom-port-direct.srs", "classical", "test")
    conv = convert_classical_yaml(yaml_text, "rule/Custom_Port_Direct.yaml")

    source_dir = tmp_path / "source"
    dist_dir = tmp_path / "dist"
    decomp_dir = tmp_path / "decomp"
    for d in (source_dir, dist_dir, decomp_dir):
        d.mkdir()

    compile_and_verify_rule(sing_box, spec, conv, source_dir, dist_dir, decomp_dir)

    with SingBoxRuleTester(sing_box, dist_dir / spec.output_filename) as tester:
        assert tester.matches("198.51.100.1", 80) is False
        assert tester.matches("198.51.100.1", 443) is False
        for port in (1, 79, 81, 442, 444, 8443, 65535):
            assert tester.matches("198.51.100.1", port) is True


def test_full_7_file_pipeline_and_unknown_syntax_failure(tmp_path: Path) -> None:
    sing_box = _get_sing_box_bin()
    upstream_dir = tmp_path / "upstream"
    upstream_dir.mkdir()

    sample_files = {
        "Tailscale_STUN.list": "# dual-stack STUN\n\nIP-CIDR,192.0.2.42/32,no-resolve\nIP-CIDR6,2001:db8::42/128,no-resolve\n",
        "Custom_Direct_Domain.yaml": "payload:\n  - '+.direct.example'\n  - 'exact.direct.example'\n",
        "Custom_Direct_Classical_IP.yaml": (
            "payload:\n"
            "  - DST-PORT,7844\n"
            "  - SRC-PORT,41641\n"
            "  - IP-CIDR,203.0.113.1/32,no-resolve\n"
            "  - IP-CIDR6,2001:db8:1::1/128,no-resolve\n"
        ),
        "Custom_Proxy_Domain.yaml": "payload:\n  - '+.proxy.example'\n  - 'exact.proxy.example'\n",
        "Custom_Proxy_Classical_IP.yaml": "payload:\n  - IP-CIDR,203.0.113.2/32,no-resolve\n",
        "Custom_Port_Direct.yaml": (
            "payload:\n  - DST-PORT,1-79\n  - DST-PORT,81-442\n  - DST-PORT,444-65535\n"
        ),
        "Steam_CDN_Domain.yaml": "payload:\n  - '+.steamserver.net'\n",
        "Steam_CDN_Classical_IP.yaml": "payload:\n  - IP-CIDR,203.0.113.128/25,no-resolve\n",
    }
    for name, content in sample_files.items():
        (upstream_dir / name).write_text(content, encoding="utf-8")

    # Good build succeeds and passes full sing-box 1.14.8 verification
    out_ok = tmp_path / "build-ok"
    manifest = build_all(
        sing_box_bin=sing_box,
        out_dir=out_ok,
        local_upstream_dir=upstream_dir,
        upstream_sha="0" * 40,
    )
    assert len(manifest["files"]) == len(RULE_SPECS)
    verify_directory(sing_box, out_ok / "dist")
    with SingBoxRuleTester(sing_box, out_ok / "dist" / "tailscale-stun-ip.srs") as tester:
        assert tester.matches("192.0.2.42", 443)
        assert not tester.matches("192.0.2.43", 443)
        assert tester.matches("2001:db8::42", 80)
        assert not tester.matches("2001:db8::43", 80)

    _check_stun_route(sing_box, out_ok / "dist" / "tailscale-stun-ip.srs", tmp_path)

    # Simulated unknown syntax fails atomically before any .srs is written
    out_fail = tmp_path / "build-fail"
    with pytest.raises(RuleConversionError, match="UNSUPPORTED-RULE"):
        build_all(
            sing_box_bin=sing_box,
            out_dir=out_fail,
            local_upstream_dir=upstream_dir,
            upstream_sha="0" * 40,
            inject_invalid_entry="UNSUPPORTED-RULE,example.com",
        )
    assert list((out_fail / "dist").glob("*.srs")) == []

    # Simulated VALID rule succeeds build, sets changed=true, AND strictly sets publish_allowed=false
    out_drill_valid = tmp_path / "build-drill-valid"
    gh_out = tmp_path / "github_output.txt"
    rc = builder_main(
        [
            "--sing-box",
            sing_box,
            "--local-upstream-dir",
            str(upstream_dir),
            "--upstream-sha",
            "0" * 40,
            "--out-dir",
            str(out_drill_valid),
            "--compare-rules-dir",
            str(out_ok / "dist"),
            "--inject-invalid-entry",
            "DST-PORT,59999",
            "--github-output",
            str(gh_out),
        ]
    )
    assert rc == 0
    outputs = dict(
        line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line
    )
    assert outputs["changed"] == "true"
    assert outputs["publish_allowed"] == "false"


def test_verifier_avoids_negative_probe_collision_with_other_rules(tmp_path: Path) -> None:
    """When upstream includes both example.com and sub.example.com, verifier must not false-fail."""
    sing_box = _get_sing_box_bin()
    yaml_text = """
payload:
  - 'example.com'
  - 'sub.example.com'
  - '+.other.org'
  - 'badother.org'
"""
    spec = RuleSpec("Collision_Domain.yaml", "collision-domain.srs", "domain", "test")
    conv = convert_domain_yaml(yaml_text, "rule/Collision_Domain.yaml")

    source_dir = tmp_path / "source"
    dist_dir = tmp_path / "dist"
    decomp_dir = tmp_path / "decomp"
    for d in (source_dir, dist_dir, decomp_dir):
        d.mkdir()

    compile_and_verify_rule(sing_box, spec, conv, source_dir, dist_dir, decomp_dir)
    # Must pick non-colliding negative probes (e.g. nonexistent-probe.example.com and nonmatch-other.org)
    verify_single_srs(sing_box, dist_dir / spec.output_filename)

def _check_stun_route(binary: str, srs: Path, tmp_path: Path) -> None:
    section = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").split("### 可选：Tailscale STUN", 1)[1]
    subscription, route = [json.loads(block) for block in re.findall(r"```json\n(.*?)\n```", section, re.S)[:2]]
    probes = [("192.0.2.42", 3478, True), ("2001:db8::42", 3478, True),
              ("192.0.2.42", 3479, False), ("192.0.2.43", 3478, False)]
    with ExitStack() as stack:
        def bound(kind):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(5)
            return sock

        hit_udp = bound(socket.SOCK_DGRAM)
        miss_udp = bound(socket.SOCK_DGRAM)
        miss_tcp = bound(socket.SOCK_STREAM)
        miss_tcp.listen()
        reservations = [bound(socket.SOCK_STREAM) for _ in probes]
        inbounds = [dict(type="direct", listen="127.0.0.1", listen_port=sock.getsockname()[1],
                         override_address=addr, override_port=port)
                    for sock, (addr, port, _) in zip(reservations, probes)]
        for sock in reservations:
            sock.close()
        def redirect(rule, listener):
            return dict(rule, action="route", outbound="direct", override_address="127.0.0.1",
                        override_port=listener.getsockname()[1])

        config = {"inbounds": inbounds, "outbounds": [{"type": "direct", "tag": "direct"}],
                  "route": {"rule_set": [dict(type="local", tag=subscription["tag"], format="binary", path=str(srs))],
                            "rules": [redirect(route, hit_udp), redirect({"network":"tcp"}, miss_tcp),
                                      redirect({}, miss_udp)]}}
        path = tmp_path / "stun-route.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.Popen([binary, "run", "-c", str(path)])
        try:
            for attempt in range(100):
                try:
                    client = socket.create_connection(("127.0.0.1", inbounds[0]["listen_port"]), timeout=1)
                    break
                except OSError:
                    if proc.poll() is not None or attempt == 99:
                        raise
                    time.sleep(0.05)
            with client:
                client.sendall(b"T")
                peer, _ = miss_tcp.accept()
                with peer:
                    assert peer.recv(1) == b"T"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for inbound, (_, _, hit) in zip(inbounds, probes):
                    sender.sendto(b"U", ("127.0.0.1", inbound["listen_port"]))
                    assert (hit_udp if hit else miss_udp).recv(1) == b"U"
        finally:
            proc.terminate()
            proc.wait(timeout=5)
