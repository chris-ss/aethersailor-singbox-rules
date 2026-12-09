"""Unit tests for OpenClash YAML -> sing-box rule-set source JSON conversion."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.builder import _extract_semantic_signature, compare_published_artifacts
from scripts.converter import (
    RuleConversionError,
    convert_classical_yaml,
    convert_domain_yaml,
)


class TestDomainConversion:
    def test_exact_and_plus_dot_and_dot_suffix(self) -> None:
        yaml_text = """
payload:
  - 'example.com'
  - '+.example.org'
  - '.subonly.net'
  - 'UPPER.Case.Com'
"""
        res = convert_domain_yaml(yaml_text, "rule/Test_Domain.yaml")
        assert res.input_entries == 4
        assert res.source_json == {
            "version": 3,
            "rules": [
                {
                    "domain": ["example.com", "upper.case.com"],
                    "domain_suffix": [".subonly.net", "example.org"],
                }
            ],
        }

    @pytest.mark.parametrize(
        "bad_entry",
        [
            "*.example.com",
            "+.*.example.com",
            "DOMAIN-SUFFIX,example.com",
            "1.1.1.1",
            "bad domain.com",
            "example..com",
            "-bad.com",
            "+.",
            ".",
            "",
        ],
    )
    def test_invalid_domain_entries_fail_explicitly(self, bad_entry: str) -> None:
        yaml_text = f"payload:\n  - '{bad_entry}'\n"
        with pytest.raises(RuleConversionError) as exc_info:
            convert_domain_yaml(yaml_text, "rule/Custom_Direct_Domain.yaml")
        msg = str(exc_info.value)
        assert "rule/Custom_Direct_Domain.yaml" in msg
        assert "payload[0]" in msg


class TestClassicalConversion:
    def test_ip_src_port_dst_port_are_split_into_independent_or_rules(self) -> None:
        yaml_text = """
payload:
  - DST-PORT,7844
  - SRC-PORT,41641
  - IP-CIDR,102.67.165.185/32,no-resolve
  - IP-CIDR6,2a01:4ff:f0:28d4::1/128,no-resolve
"""
        res = convert_classical_yaml(yaml_text, "rule/Custom_Direct_Classical_IP.yaml")
        assert res.input_entries == 4
        assert res.no_resolve_count == 2
        rules = res.source_json["rules"]
        # Must be 3 independent rule objects so ip_cidr / port / source_port are OR'd, never AND'd
        assert rules == [
            {"ip_cidr": ["102.67.165.185/32", "2a01:4ff:f0:28d4::1/128"]},
            {"port": [7844]},
            {"source_port": [41641]},
        ]
        # Semantic signature extractor must accept this without error
        sig = _extract_semantic_signature(res.source_json, "test")
        assert sig["dst_ports"] == [7844]
        assert sig["src_ports"] == [41641]

    def test_port_ranges_and_boundaries(self) -> None:
        yaml_text = """
payload:
  - DST-PORT,1-79
  - DST-PORT,81-442
  - DST-PORT,444-65535
  - SRC-PORT,10000-10010
  - SRC-PORT,41641-41641
"""
        res = convert_classical_yaml(yaml_text, "rule/Custom_Port_Direct.yaml")
        assert res.source_json["rules"] == [
            {"port_range": ["1:79", "81:442", "444:65535"]},
            {"source_port": [41641], "source_port_range": ["10000:10010"]},
        ]

    def test_rejects_mixed_and_rule_in_signature_validator(self) -> None:
        bad = {
            "version": 3,
            "rules": [{"ip_cidr": ["1.1.1.1/32"], "port": [7844]}],
        }
        with pytest.raises(RuntimeError, match="unintended AND semantics"):
            _extract_semantic_signature(bad, "bad")

    @pytest.mark.parametrize(
        "bad_entry",
        [
            "UNKNOWN-TYPE,example.com",
            "GEOIP,CN",
            "PROCESS-NAME,curl",
            "IP-ASN,13335,no-resolve",
            "IP-CIDR,1.1.1.1",  # missing prefix length
            "IP-CIDR,1.1.1.1/24,no-resolve",  # host bits set
            "IP-CIDR,2001:db8::/32,no-resolve",  # IPv6 in IP-CIDR
            "IP-CIDR6,1.1.1.1/32,no-resolve",  # IPv4 in IP-CIDR6
            "IP-CIDR,1.1.1.1/32,unknown-flag",
            "DST-PORT,0",
            "DST-PORT,65536",
            "DST-PORT,500-400",
            "DST-PORT,80/443",
            "DST-PORT,80,extra",
            "SRC-PORT,abc",
            "JUSTONEFIELD",
        ],
    )
    def test_unknown_or_invalid_classical_entries_fail_explicitly(self, bad_entry: str) -> None:
        yaml_text = f"payload:\n  - {bad_entry}\n"
        with pytest.raises(RuleConversionError) as exc_info:
            convert_classical_yaml(yaml_text, "rule/Custom_Direct_Classical_IP.yaml")
        msg = str(exc_info.value)
        assert "rule/Custom_Direct_Classical_IP.yaml" in msg
        assert bad_entry in msg

    @pytest.mark.parametrize(
        "bad_yaml",
        [
            "",
            "   \n# comment only\n",
            "payload: []\n",
            "rules:\n  - DST-PORT,80\n",
            "payload:\n  - DST-PORT,80\nextra_key: 1\n",
            "payload: not-a-list\n",
            "payload:\n  - 12345\n",
        ],
    )
    def test_empty_or_malformed_yaml_fails(self, bad_yaml: str) -> None:
        with pytest.raises(RuleConversionError) as exc_info:
            convert_classical_yaml(bad_yaml, "rule/Custom_Port_Direct.yaml")
        assert "rule/Custom_Port_Direct.yaml" in str(exc_info.value)


class TestChangeDetection:
    def test_no_change_detected_when_all_seven_srs_identical(self, tmp_path: Path) -> None:
        from scripts.rules_config import RULE_SPECS

        dist = tmp_path / "dist"
        old = tmp_path / "old"
        dist.mkdir()
        old.mkdir()
        for spec in RULE_SPECS:
            payload = f"srs-bytes-{spec.output_filename}".encode()
            (dist / spec.output_filename).write_bytes(payload)
            (old / spec.output_filename).write_bytes(payload)

        assert compare_published_artifacts(dist, old) is False

        # Modify one file -> change detected
        (dist / RULE_SPECS[0].output_filename).write_bytes(b"modified")
        assert compare_published_artifacts(dist, old) is True


class TestVerifierProbeSelection:
    def test_negative_domain_probe_skips_colliding_entries(self) -> None:
        from scripts.verify_srs import _domain_matches_signature, _pick_non_matching_domain_probe

        sig = {
            "domain": ["example.com", "sub.example.com", "badother.org"],
            "domain_suffix": ["other.org"],
            "domain_keyword": [],
            "domain_regex": [],
        }
        assert _domain_matches_signature("sub.example.com", sig) is True
        assert _domain_matches_signature("badother.org", sig) is True

        neg_sub = _pick_non_matching_domain_probe(
            ["sub.example.com", "nonexistent-probe.example.com"], sig
        )
        assert neg_sub == "nonexistent-probe.example.com"

        neg_sim = _pick_non_matching_domain_probe(
            ["badother.org", "nonmatch-other.org"], sig
        )
        assert neg_sim == "nonmatch-other.org"

    def test_negative_ip_probe_skips_colliding_cidrs(self) -> None:
        from scripts.verify_srs import _pick_non_matching_ip

        picked = _pick_non_matching_ip(
            ["198.51.100.0/24"],
            ("198.51.100.254", "192.0.2.254"),
        )
        assert picked == "192.0.2.254"
