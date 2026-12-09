"""Strict converter from OpenClash/Mihomo rule YAML to sing-box rule-set source JSON.

Design guarantees:
1. Domain semantics:
   - Plain domain ``example.com`` -> ``domain`` (exact match only).
   - ``+.example.com`` -> ``domain_suffix`` ``"example.com"`` (matches root and subdomains,
     never ``badexample.com``).
   - ``.example.com`` -> ``domain_suffix`` ``".example.com"`` (subdomains only).
2. IP and port semantics:
   - ``IP-CIDR`` / ``IP-CIDR6`` -> ``ip_cidr`` (strict CIDR validation, optional ``no-resolve``).
   - ``SRC-IP-CIDR`` / ``SRC-IP-CIDR6`` -> ``source_ip_cidr``.
   - ``DST-PORT`` -> ``port`` (single int) or ``port_range`` (``"start:end"``).
   - ``SRC-PORT`` -> ``source_port`` (single int) or ``source_port_range`` (``"start:end"``).
3. Pure OR semantics across upstream entries:
   - In sing-box headless rules, fields from different matching groups inside one rule object
     are combined with AND (e.g. ``ip_cidr`` AND ``port`` AND ``source_port``).
   - Therefore, this converter emits separate headless rule objects in ``rules[]`` for each
     independent matching group (domains, destination IP CIDRs, source IP CIDRs, destination
     ports, source ports), ensuring any upstream entry matches independently.
4. Fail-fast on unknown or invalid syntax:
   - Missing/invalid YAML, missing/empty ``payload``, unsupported rule types, unexpected
     modifiers, invalid domains/CIDRs/ports all raise ``RuleConversionError`` with source
     filename, entry index, and offending raw value.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from scripts.rules_config import SING_BOX_RULE_SET_SOURCE_VERSION


class RuleConversionError(ValueError):
    """Raised when an upstream YAML file contains unsupported or invalid syntax."""

    def __init__(
        self,
        source_file: str,
        message: str,
        *,
        entry_index: int | None = None,
        entry_value: Any = None,
    ) -> None:
        self.source_file = source_file
        self.entry_index = entry_index
        self.entry_value = entry_value
        location = f"{source_file}"
        if entry_index is not None:
            location += f" (payload[{entry_index}])"
        detail = f"{location}: {message}"
        if entry_value is not None:
            detail += f" | entry={entry_value!r}"
        super().__init__(detail)


# Valid hostname label: ASCII alphanumeric, hyphen (not leading/trailing), underscore allowed in some DNS records
# Reject wildcards (*), spaces, slashes, commas, leading/trailing dots, empty labels.
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_PORT_RANGE_RE = re.compile(r"^(\d+)-(\d+)$")
_SINGLE_PORT_RE = re.compile(r"^(\d+)$")


def _validate_domain_name(domain: str, source_file: str, idx: int, raw: str) -> str:
    """Validate and normalize a domain name (lowercase, no leading/trailing dot)."""
    if not domain:
        raise RuleConversionError(
            source_file, "empty domain value", entry_index=idx, entry_value=raw
        )
    if any(ch.isspace() for ch in domain):
        raise RuleConversionError(
            source_file, "domain contains whitespace", entry_index=idx, entry_value=raw
        )
    if "*" in domain or "+" in domain or "/" in domain or ":" in domain or "," in domain:
        raise RuleConversionError(
            source_file,
            "unsupported wildcard or invalid character in domain",
            entry_index=idx,
            entry_value=raw,
        )
    normalized = domain.lower()
    if normalized.startswith(".") or normalized.endswith("."):
        raise RuleConversionError(
            source_file,
            "unexpected leading or trailing dot in domain",
            entry_index=idx,
            entry_value=raw,
        )
    if len(normalized) > 253:
        raise RuleConversionError(
            source_file, "domain exceeds 253 characters", entry_index=idx, entry_value=raw
        )
    # Reject bare IP addresses placed in a domain rule
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise RuleConversionError(
            source_file,
            "IP address is not valid as a domain rule",
            entry_index=idx,
            entry_value=raw,
        )

    labels = normalized.split(".")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise RuleConversionError(
                source_file,
                f"invalid domain label {label!r}",
                entry_index=idx,
                entry_value=raw,
            )
    return normalized


def _validate_cidr(
    cidr_str: str, expected_version: int, source_file: str, idx: int, raw: str
) -> str:
    """Validate an IPv4 or IPv6 CIDR (strict host-bits check) and return canonical form."""
    if "/" not in cidr_str:
        raise RuleConversionError(
            source_file,
            "CIDR entry must include prefix length (e.g. /32 or /128)",
            entry_index=idx,
            entry_value=raw,
        )
    try:
        net = ipaddress.ip_network(cidr_str, strict=True)
    except ValueError as exc:
        raise RuleConversionError(
            source_file,
            f"invalid CIDR {cidr_str!r}: {exc}",
            entry_index=idx,
            entry_value=raw,
        ) from exc
    if net.version != expected_version:
        raise RuleConversionError(
            source_file,
            f"IP version mismatch: expected IPv{expected_version}, got IPv{net.version}",
            entry_index=idx,
            entry_value=raw,
        )
    return str(net)


def _parse_port_spec(
    port_str: str, source_file: str, idx: int, raw: str
) -> tuple[int | None, str | None]:
    """Parse a single port or inclusive port range (e.g. '7844' or '1-79').

    Returns ``(single_port, None)`` or ``(None, 'start:end')``.
    """
    m_single = _SINGLE_PORT_RE.match(port_str)
    if m_single:
        port = int(m_single.group(1))
        if not (1 <= port <= 65535):
            raise RuleConversionError(
                source_file,
                f"port out of valid range 1..65535: {port}",
                entry_index=idx,
                entry_value=raw,
            )
        return port, None

    m_range = _PORT_RANGE_RE.match(port_str)
    if m_range:
        start, end = int(m_range.group(1)), int(m_range.group(2))
        if not (1 <= start <= 65535) or not (1 <= end <= 65535):
            raise RuleConversionError(
                source_file,
                f"port range endpoints out of valid range 1..65535: {port_str}",
                entry_index=idx,
                entry_value=raw,
            )
        if start > end:
            raise RuleConversionError(
                source_file,
                f"port range start exceeds end: {port_str}",
                entry_index=idx,
                entry_value=raw,
            )
        if start == end:
            return start, None
        return None, f"{start}:{end}"

    raise RuleConversionError(
        source_file,
        f"invalid port specification {port_str!r}",
        entry_index=idx,
        entry_value=raw,
    )


@dataclass
class ConversionResult:
    source_file: str
    kind: str
    input_entries: int
    source_json: dict[str, Any]
    type_counts: dict[str, int] = field(default_factory=dict)
    no_resolve_count: int = 0


def _load_payload(yaml_text: str, source_file: str) -> list[str]:
    if not yaml_text or not yaml_text.strip():
        raise RuleConversionError(source_file, "upstream YAML file is empty")
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise RuleConversionError(source_file, f"invalid YAML syntax: {exc}") from exc

    if not isinstance(parsed, dict):
        raise RuleConversionError(
            source_file,
            f"expected top-level YAML mapping with 'payload', got {type(parsed).__name__}",
        )
    unexpected_keys = set(parsed.keys()) - {"payload"}
    if unexpected_keys:
        raise RuleConversionError(
            source_file,
            f"unsupported top-level YAML keys: {sorted(unexpected_keys)}",
        )
    if "payload" not in parsed:
        raise RuleConversionError(source_file, "missing required 'payload' key")

    payload = parsed["payload"]
    if not isinstance(payload, list):
        raise RuleConversionError(
            source_file,
            f"'payload' must be a list, got {type(payload).__name__}",
        )
    if len(payload) == 0:
        raise RuleConversionError(source_file, "'payload' is empty (0 rules)")

    entries: list[str] = []
    for idx, item in enumerate(payload):
        if not isinstance(item, str):
            raise RuleConversionError(
                source_file,
                f"payload entry must be a string, got {type(item).__name__}",
                entry_index=idx,
                entry_value=item,
            )
        stripped = item.strip()
        if not stripped:
            raise RuleConversionError(
                source_file,
                "payload entry is empty or whitespace-only",
                entry_index=idx,
                entry_value=item,
            )
        entries.append(stripped)
    return entries


def _build_rules_array(
    *,
    domains: set[str],
    domain_suffixes: set[str],
    domain_keywords: set[str],
    domain_regexes: set[str],
    ip_cidrs: set[str],
    source_ip_cidrs: set[str],
    dst_ports: set[int],
    dst_port_ranges: set[str],
    src_ports: set[int],
    src_port_ranges: set[str],
) -> list[dict[str, Any]]:
    """Build sing-box headless rules with guaranteed OR semantics across matching groups."""
    rules: list[dict[str, Any]] = []

    domain_rule: dict[str, Any] = {}
    if domains:
        domain_rule["domain"] = sorted(domains)
    if domain_suffixes:
        domain_rule["domain_suffix"] = sorted(domain_suffixes)
    if domain_keywords:
        domain_rule["domain_keyword"] = sorted(domain_keywords)
    if domain_regexes:
        domain_rule["domain_regex"] = sorted(domain_regexes)
    if domain_rule:
        rules.append(domain_rule)

    if ip_cidrs:
        # Sort IPv4 then IPv6 deterministically by network address & prefixlen
        sorted_ips = sorted(
            ip_cidrs,
            key=lambda s: (
                ipaddress.ip_network(s).version,
                int(ipaddress.ip_network(s).network_address),
                ipaddress.ip_network(s).prefixlen,
            ),
        )
        rules.append({"ip_cidr": sorted_ips})

    if source_ip_cidrs:
        sorted_src_ips = sorted(
            source_ip_cidrs,
            key=lambda s: (
                ipaddress.ip_network(s).version,
                int(ipaddress.ip_network(s).network_address),
                ipaddress.ip_network(s).prefixlen,
            ),
        )
        rules.append({"source_ip_cidr": sorted_src_ips})

    dst_port_rule: dict[str, Any] = {}
    if dst_ports:
        dst_port_rule["port"] = sorted(dst_ports)
    if dst_port_ranges:
        dst_port_rule["port_range"] = sorted(
            dst_port_ranges, key=lambda r: tuple(int(x) for x in r.split(":"))
        )
    if dst_port_rule:
        rules.append(dst_port_rule)

    src_port_rule: dict[str, Any] = {}
    if src_ports:
        src_port_rule["source_port"] = sorted(src_ports)
    if src_port_ranges:
        src_port_rule["source_port_range"] = sorted(
            src_port_ranges, key=lambda r: tuple(int(x) for x in r.split(":"))
        )
    if src_port_rule:
        rules.append(src_port_rule)

    return rules


def convert_domain_yaml(yaml_text: str, source_file: str) -> ConversionResult:
    """Convert an OpenClash ``behavior: domain`` YAML file to sing-box source JSON."""
    entries = _load_payload(yaml_text, source_file)

    domains: set[str] = set()
    domain_suffixes: set[str] = set()
    type_counts: dict[str, int] = {}

    for idx, entry in enumerate(entries):
        if "," in entry:
            raise RuleConversionError(
                source_file,
                "classical comma-separated rule found in domain-behavior YAML",
                entry_index=idx,
                entry_value=entry,
            )
        if entry.startswith("+."):
            base = _validate_domain_name(entry[2:], source_file, idx, entry)
            # sing-box domain_suffix without leading dot matches root AND subdomains,
            # and never matches sibling suffix like badexample.com
            domain_suffixes.add(base)
            type_counts["DOMAIN-SUFFIX (+.)"] = type_counts.get("DOMAIN-SUFFIX (+.)", 0) + 1
        elif entry.startswith("."):
            # Clash '.example.com' matches subdomains only (not root domain);
            # sing-box domain_suffix with leading dot has identical subdomain-only semantics.
            base = _validate_domain_name(entry[1:], source_file, idx, entry)
            domain_suffixes.add(f".{base}")
            type_counts["DOMAIN-SUFFIX (.)"] = type_counts.get("DOMAIN-SUFFIX (.)", 0) + 1
        else:
            exact = _validate_domain_name(entry, source_file, idx, entry)
            domains.add(exact)
            type_counts["DOMAIN (exact)"] = type_counts.get("DOMAIN (exact)", 0) + 1

    rules = _build_rules_array(
        domains=domains,
        domain_suffixes=domain_suffixes,
        domain_keywords=set(),
        domain_regexes=set(),
        ip_cidrs=set(),
        source_ip_cidrs=set(),
        dst_ports=set(),
        dst_port_ranges=set(),
        src_ports=set(),
        src_port_ranges=set(),
    )
    if not rules:
        raise RuleConversionError(source_file, "conversion produced 0 sing-box rules")

    return ConversionResult(
        source_file=source_file,
        kind="domain",
        input_entries=len(entries),
        source_json={"version": SING_BOX_RULE_SET_SOURCE_VERSION, "rules": rules},
        type_counts=type_counts,
    )


def convert_classical_yaml(yaml_text: str, source_file: str) -> ConversionResult:
    """Convert an OpenClash ``behavior: classical`` YAML file to sing-box source JSON."""
    return _convert_classical_entries(_load_payload(yaml_text, source_file), source_file)


def _convert_classical_entries(entries: list[str], source_file: str) -> ConversionResult:

    domains: set[str] = set()
    domain_suffixes: set[str] = set()
    domain_keywords: set[str] = set()
    domain_regexes: set[str] = set()
    ip_cidrs: set[str] = set()
    source_ip_cidrs: set[str] = set()
    dst_ports: set[int] = set()
    dst_port_ranges: set[str] = set()
    src_ports: set[int] = set()
    src_port_ranges: set[str] = set()

    type_counts: dict[str, int] = {}
    no_resolve_count = 0

    for idx, entry in enumerate(entries):
        parts = [p.strip() for p in entry.split(",")]
        if len(parts) < 2 or not parts[0] or not parts[1]:
            raise RuleConversionError(
                source_file,
                "malformed classical rule entry (expected TYPE,VALUE[,OPTION])",
                entry_index=idx,
                entry_value=entry,
            )

        rule_type = parts[0].upper()
        value = parts[1]
        extras = parts[2:]

        if rule_type in ("IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "SRC-IP-CIDR6"):
            if len(extras) > 1 or (len(extras) == 1 and extras[0].lower() != "no-resolve"):
                raise RuleConversionError(
                    source_file,
                    f"unsupported modifier(s) on {rule_type}: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            if extras and extras[0].lower() == "no-resolve":
                no_resolve_count += 1
            expected_ver = 6 if rule_type.endswith("6") else 4
            canonical = _validate_cidr(value, expected_ver, source_file, idx, entry)
            if rule_type.startswith("SRC-"):
                source_ip_cidrs.add(canonical)
            else:
                ip_cidrs.add(canonical)
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        elif rule_type in ("DST-PORT", "SRC-PORT"):
            if extras:
                raise RuleConversionError(
                    source_file,
                    f"unexpected extra field(s) on {rule_type}: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            single, port_range = _parse_port_spec(value, source_file, idx, entry)
            if rule_type == "DST-PORT":
                if single is not None:
                    dst_ports.add(single)
                else:
                    assert port_range is not None
                    dst_port_ranges.add(port_range)
            else:
                if single is not None:
                    src_ports.add(single)
                else:
                    assert port_range is not None
                    src_port_ranges.add(port_range)
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        elif rule_type == "DOMAIN":
            if extras:
                raise RuleConversionError(
                    source_file,
                    f"unexpected extra field(s) on DOMAIN: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            domains.add(_validate_domain_name(value, source_file, idx, entry))
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        elif rule_type == "DOMAIN-SUFFIX":
            if extras:
                raise RuleConversionError(
                    source_file,
                    f"unexpected extra field(s) on DOMAIN-SUFFIX: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            if value.startswith("+."):
                base = _validate_domain_name(value[2:], source_file, idx, entry)
                domain_suffixes.add(base)
            elif value.startswith("."):
                base = _validate_domain_name(value[1:], source_file, idx, entry)
                domain_suffixes.add(f".{base}")
            else:
                base = _validate_domain_name(value, source_file, idx, entry)
                domain_suffixes.add(base)
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        elif rule_type == "DOMAIN-KEYWORD":
            if extras:
                raise RuleConversionError(
                    source_file,
                    f"unexpected extra field(s) on DOMAIN-KEYWORD: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            if any(ch.isspace() for ch in value):
                raise RuleConversionError(
                    source_file,
                    "DOMAIN-KEYWORD contains whitespace",
                    entry_index=idx,
                    entry_value=entry,
                )
            domain_keywords.add(value.lower())
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        elif rule_type == "DOMAIN-REGEX":
            if extras:
                raise RuleConversionError(
                    source_file,
                    f"unexpected extra field(s) on DOMAIN-REGEX: {extras}",
                    entry_index=idx,
                    entry_value=entry,
                )
            try:
                re.compile(value)
            except re.error as exc:
                raise RuleConversionError(
                    source_file,
                    f"invalid regex in DOMAIN-REGEX: {exc}",
                    entry_index=idx,
                    entry_value=entry,
                ) from exc
            domain_regexes.add(value)
            type_counts[rule_type] = type_counts.get(rule_type, 0) + 1

        else:
            raise RuleConversionError(
                source_file,
                f"unsupported classical rule type {rule_type!r}",
                entry_index=idx,
                entry_value=entry,
            )

    rules = _build_rules_array(
        domains=domains,
        domain_suffixes=domain_suffixes,
        domain_keywords=domain_keywords,
        domain_regexes=domain_regexes,
        ip_cidrs=ip_cidrs,
        source_ip_cidrs=source_ip_cidrs,
        dst_ports=dst_ports,
        dst_port_ranges=dst_port_ranges,
        src_ports=src_ports,
        src_port_ranges=src_port_ranges,
    )
    if not rules:
        raise RuleConversionError(source_file, "conversion produced 0 sing-box rules")

    return ConversionResult(
        source_file=source_file,
        kind="classical",
        input_entries=len(entries),
        source_json={"version": SING_BOX_RULE_SET_SOURCE_VERSION, "rules": rules},
        type_counts=type_counts,
        no_resolve_count=no_resolve_count,
    )


def convert_rule_yaml(yaml_text: str, kind: str, source_file: str) -> ConversionResult:
    """Dispatch conversion according to rule file kind ('domain' or 'classical')."""
    if kind == "ip-list":
        entries = []
        for number, line in enumerate(yaml_text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.partition(",")[0].upper() not in {"IP-CIDR", "IP-CIDR6"}:
                raise RuleConversionError(source_file, "expected destination CIDR", entry_index=number, entry_value=line)
            rule_type, _, fields = line.partition(",")
            expected = "/32" if rule_type.upper() == "IP-CIDR" else "/128"
            if not fields.partition(",")[0].strip().endswith(expected):
                raise RuleConversionError(source_file, f"expected host prefix {expected}", entry_index=number, entry_value=line)
            entries.append(line)
        return _convert_classical_entries(entries, source_file)
    if kind == "domain":
        return convert_domain_yaml(yaml_text, source_file)
    if kind == "classical":
        return convert_classical_yaml(yaml_text, source_file)
    raise ValueError(f"Unknown rule kind: {kind!r}")
