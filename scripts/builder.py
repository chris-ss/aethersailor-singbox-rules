"""Build pipeline: fetch upstream at a single commit SHA, convert, compile, decompile-verify."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scripts.converter import ConversionResult, RuleConversionError, convert_rule_yaml
from scripts.rules_config import (
    RULE_SPECS,
    SING_BOX_VERSION,
    UPSTREAM_BRANCH,
    UPSTREAM_OWNER,
    UPSTREAM_REPO,
    RuleSpec,
)

# Fields that belong to each mutually independent headless rule group in sing-box.
_DOMAIN_FIELDS = {"domain", "domain_suffix", "domain_keyword", "domain_regex"}
_DST_IP_FIELDS = {"ip_cidr"}
_SRC_IP_FIELDS = {"source_ip_cidr"}
_DST_PORT_FIELDS = {"port", "port_range"}
_SRC_PORT_FIELDS = {"source_port", "source_port_range"}
_ALLOWED_GROUPS = (
    _DOMAIN_FIELDS,
    _DST_IP_FIELDS,
    _SRC_IP_FIELDS,
    _DST_PORT_FIELDS,
    _SRC_PORT_FIELDS,
)


def _github_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "aethersailor-singbox-rules-builder/1.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_get_bytes(url: str, *, use_github_headers: bool = False) -> bytes:
    req = urllib.request.Request(
        url,
        headers=_github_headers() if use_github_headers else {"User-Agent": "aethersailor-singbox-rules-builder/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} fetching {url}")
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} fetching {url}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error fetching {url}: {exc.reason}") from exc


def resolve_upstream_commit_sha(
    owner: str = UPSTREAM_OWNER,
    repo: str = UPSTREAM_REPO,
    branch: str = UPSTREAM_BRANCH,
) -> str:
    """Resolve the exact HEAD commit SHA of upstream branch so all 7 files share one commit."""
    url = f"https://api.github.com/repos/{owner}/{repo}/commits/{branch}"
    data = json.loads(_http_get_bytes(url, use_github_headers=True).decode("utf-8"))
    sha = data.get("sha")
    if not isinstance(sha, str) or len(sha) != 40:
        raise RuntimeError(f"Unexpected commit SHA payload from {url}: {data!r}")
    return sha


def fetch_upstream_file(
    commit_sha: str,
    spec: RuleSpec,
    owner: str = UPSTREAM_OWNER,
    repo: str = UPSTREAM_REPO,
) -> str:
    """Download one upstream YAML file pinned to a specific commit SHA."""
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{commit_sha}/{spec.upstream_path}"
    raw = _http_get_bytes(url)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuleConversionError(spec.upstream_path, f"file is not valid UTF-8: {exc}") from exc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sing_box_version(sing_box_bin: str, expected_version: str = SING_BOX_VERSION) -> str:
    """Verify the sing-box binary runs and matches the pinned compiler version."""
    proc = subprocess.run(
        [sing_box_bin, "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"sing-box version failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    first_line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if expected_version not in first_line:
        raise RuntimeError(
            f"sing-box version mismatch: expected {expected_version!r}, got {first_line!r}"
        )
    return first_line


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _expand_ports(ports: list[int], port_ranges: list[str]) -> set[int]:
    result: set[int] = set()
    for p in ports:
        if not isinstance(p, int) or not (1 <= p <= 65535):
            raise ValueError(f"Invalid port in rule-set: {p!r}")
        result.add(p)
    for pr in port_ranges:
        start_s, end_s = pr.split(":", 1)
        start = int(start_s) if start_s else 0
        end = int(end_s) if end_s else 65535
        result.update(range(start, end + 1))
    return result


def _collapse_cidrs(cidrs: list[str]) -> tuple[list[str], list[str]]:
    v4 = [ipaddress.IPv4Network(c) for c in cidrs if ipaddress.ip_network(c).version == 4]
    v6 = [ipaddress.IPv6Network(c) for c in cidrs if ipaddress.ip_network(c).version == 6]
    return (
        [str(n) for n in ipaddress.collapse_addresses(v4)],
        [str(n) for n in ipaddress.collapse_addresses(v6)],
    )


def _extract_semantic_signature(rule_set_json: dict[str, Any], label: str) -> dict[str, Any]:
    """Extract canonical semantic signature and verify strict OR-group isolation."""
    rules = rule_set_json.get("rules")
    if not isinstance(rules, list) or not rules:
        raise RuntimeError(f"{label}: missing or empty 'rules' list")

    domains: set[str] = set()
    domain_suffixes: set[str] = set()
    domain_keywords: set[str] = set()
    domain_regexes: set[str] = set()
    ip_cidrs: list[str] = []
    source_ip_cidrs: list[str] = []
    dst_ports: list[int] = []
    dst_port_ranges: list[str] = []
    src_ports: list[int] = []
    src_port_ranges: list[str] = []

    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise RuntimeError(f"{label}: rules[{i}] is not an object")
        keys = set(rule.keys())
        if not keys:
            raise RuntimeError(f"{label}: rules[{i}] is empty")

        matched_groups = [g for g in _ALLOWED_GROUPS if keys & g]
        all_allowed = set().union(*_ALLOWED_GROUPS)
        unknown_keys = keys - all_allowed
        if unknown_keys:
            raise RuntimeError(f"{label}: rules[{i}] has unexpected keys {sorted(unknown_keys)}")
        if len(matched_groups) != 1:
            raise RuntimeError(
                f"{label}: rules[{i}] mixes multiple matching groups ({sorted(keys)}), "
                "which would introduce unintended AND semantics"
            )

        domains.update(_as_list(rule.get("domain")))
        domain_suffixes.update(_as_list(rule.get("domain_suffix")))
        domain_keywords.update(_as_list(rule.get("domain_keyword")))
        domain_regexes.update(_as_list(rule.get("domain_regex")))
        ip_cidrs.extend(_as_list(rule.get("ip_cidr")))
        source_ip_cidrs.extend(_as_list(rule.get("source_ip_cidr")))
        dst_ports.extend(_as_list(rule.get("port")))
        dst_port_ranges.extend(_as_list(rule.get("port_range")))
        src_ports.extend(_as_list(rule.get("source_port")))
        src_port_ranges.extend(_as_list(rule.get("source_port_range")))

    # Normalize domains covered by domain_suffix (sing-box Dump() folds exact domain into suffix if redundant)
    def _covered_by_suffix(d: str) -> bool:
        for s in domain_suffixes:
            if s.startswith("."):
                if d.endswith(s):
                    return True
            else:
                if d == s or d.endswith("." + s):
                    return True
        return False

    effective_domains = sorted(d for d in domains if not _covered_by_suffix(d))
    return {
        "domain": effective_domains,
        "domain_suffix": sorted(domain_suffixes),
        "domain_keyword": sorted(domain_keywords),
        "domain_regex": sorted(domain_regexes),
        "ip_cidr": _collapse_cidrs(ip_cidrs),
        "source_ip_cidr": _collapse_cidrs(source_ip_cidrs),
        "dst_ports": sorted(_expand_ports(dst_ports, dst_port_ranges)),
        "src_ports": sorted(_expand_ports(src_ports, src_port_ranges)),
    }


def compile_and_verify_rule(
    sing_box_bin: str,
    spec: RuleSpec,
    conv: ConversionResult,
    source_dir: Path,
    dist_dir: Path,
    decompile_dir: Path,
) -> dict[str, Any]:
    """Write source JSON, compile to .srs, decompile back, and assert semantic equality."""
    source_json_path = source_dir / f"{spec.tag}.json"
    srs_path = dist_dir / spec.output_filename
    decompiled_path = decompile_dir / f"{spec.tag}.decompiled.json"

    source_json_path.write_text(
        json.dumps(conv.source_json, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    compile_proc = subprocess.run(
        [sing_box_bin, "rule-set", "compile", "--output", str(srs_path), str(source_json_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        raise RuntimeError(
            f"sing-box compile failed for {spec.upstream_path} -> {spec.output_filename}: "
            f"{compile_proc.stderr.strip() or compile_proc.stdout.strip()}"
        )
    if not srs_path.exists() or srs_path.stat().st_size == 0:
        raise RuntimeError(f"Compiled SRS file is missing or empty: {srs_path}")

    decompile_proc = subprocess.run(
        [sing_box_bin, "rule-set", "decompile", "--output", str(decompiled_path), str(srs_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if decompile_proc.returncode != 0:
        raise RuntimeError(
            f"sing-box decompile failed for {spec.output_filename}: "
            f"{decompile_proc.stderr.strip() or decompile_proc.stdout.strip()}"
        )

    decompiled_json = json.loads(decompiled_path.read_text(encoding="utf-8"))
    expected_sig = _extract_semantic_signature(conv.source_json, f"{spec.tag} (source)")
    actual_sig = _extract_semantic_signature(decompiled_json, f"{spec.tag} (decompiled)")
    if expected_sig != actual_sig:
        diffs = [k for k in expected_sig if expected_sig[k] != actual_sig[k]]
        raise RuntimeError(
            f"Decompiled SRS semantic mismatch for {spec.output_filename} in fields {diffs}"
        )

    return {
        "upstream_file": spec.upstream_path,
        "output_file": spec.output_filename,
        "kind": spec.kind,
        "description": spec.description,
        "input_entries": conv.input_entries,
        "rule_types": dict(sorted(conv.type_counts.items())),
        "no_resolve_entries": conv.no_resolve_count,
        "srs_version": decompiled_json.get("version"),
        "size_bytes": srs_path.stat().st_size,
        "sha256": sha256_file(srs_path),
    }


def build_all(
    *,
    sing_box_bin: str,
    out_dir: Path,
    local_upstream_dir: Path | None = None,
    upstream_sha: str | None = None,
    inject_invalid_entry: str | None = None,
    inject_target_file: str = "Custom_Direct_Classical_IP.yaml",
) -> dict[str, Any]:
    """Run the full 7-file build pipeline atomically into out_dir."""
    compiler_banner = check_sing_box_version(sing_box_bin)

    source_dir = out_dir / "source"
    dist_dir = out_dir / "dist"
    decompile_dir = out_dir / "decompiled"
    for d in (source_dir, dist_dir, decompile_dir):
        d.mkdir(parents=True, exist_ok=True)

    if local_upstream_dir is not None:
        resolved_sha = upstream_sha or "local"
    else:
        resolved_sha = upstream_sha or resolve_upstream_commit_sha()

    print(f"Compiler: {compiler_banner}")
    print(f"Upstream: {UPSTREAM_OWNER}/{UPSTREAM_REPO}@{resolved_sha}")

    # Phase 1: fetch/read ALL 7 upstream YAML files and convert strictly
    conversions: list[tuple[RuleSpec, ConversionResult]] = []
    for spec in RULE_SPECS:
        if local_upstream_dir is not None:
            yaml_path = local_upstream_dir / spec.upstream_filename
            if not yaml_path.is_file():
                raise RuleConversionError(
                    spec.upstream_path, f"missing upstream file at {yaml_path}"
                )
            yaml_text = yaml_path.read_text(encoding="utf-8")
        else:
            yaml_text = fetch_upstream_file(resolved_sha, spec)

        if inject_invalid_entry and spec.upstream_filename == inject_target_file:
            print(
                f"[DRILL] Injecting simulated entry into {spec.upstream_path}: "
                f"{inject_invalid_entry!r}"
            )
            yaml_text = yaml_text.rstrip() + f"\n  - {inject_invalid_entry}\n"

        conv = convert_rule_yaml(yaml_text, spec.kind, spec.upstream_path)
        conversions.append((spec, conv))
        print(
            f"[CONVERT] {spec.upstream_path} -> {spec.tag}.json "
            f"({conv.input_entries} entries: {dict(sorted(conv.type_counts.items()))})"
        )

    # Phase 2: compile ALL 7 files with sing-box and decompile-verify each one
    file_records: list[dict[str, Any]] = []
    for spec, conv in conversions:
        record = compile_and_verify_rule(
            sing_box_bin, spec, conv, source_dir, dist_dir, decompile_dir
        )
        file_records.append(record)
        print(
            f"[VERIFY]  {record['output_file']} "
            f"({record['size_bytes']} B, srs_v{record['srs_version']}, sha256={record['sha256'][:16]}...)"
        )

    manifest = {
        "upstream_repo": f"{UPSTREAM_OWNER}/{UPSTREAM_REPO}",
        "upstream_branch": UPSTREAM_BRANCH,
        "upstream_commit": resolved_sha,
        "sing_box_version": SING_BOX_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": file_records,
    }
    manifest_path = dist_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def compare_published_artifacts(dist_dir: Path, existing_rules_dir: Path) -> bool:
    """Return True if any of the 7 .srs artifacts changed (or are missing in existing_rules_dir)."""
    for spec in RULE_SPECS:
        new_file = dist_dir / spec.output_filename
        old_file = existing_rules_dir / spec.output_filename
        if not old_file.is_file():
            return True
        if sha256_file(new_file) != sha256_file(old_file):
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and verify sing-box .srs rule-sets from Aethersailor/Custom_OpenClash_Rules."
    )
    parser.add_argument(
        "--sing-box",
        default="sing-box",
        help="Path to official sing-box 1.14.8 binary (default: sing-box)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("build"),
        help="Output working directory (writes source/, dist/, decompiled/)",
    )
    parser.add_argument(
        "--local-upstream-dir",
        type=Path,
        default=None,
        help="Read the 7 YAML files from a local directory instead of GitHub",
    )
    parser.add_argument(
        "--upstream-sha",
        default=None,
        help="Pin upstream Git commit SHA (default: resolve HEAD of upstream main)",
    )
    parser.add_argument(
        "--inject-invalid-entry",
        default=None,
        help="For failure-drill testing only: append a simulated rule line before conversion",
    )
    parser.add_argument(
        "--inject-target-file",
        default="Custom_Direct_Classical_IP.yaml",
        help="Target upstream filename for --inject-invalid-entry",
    )
    parser.add_argument(
        "--compare-rules-dir",
        type=Path,
        default=None,
        help="Compare newly built .srs files against an existing rules checkout and write changed=true/false",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional GitHub Actions output file to write changed/upstream_sha metadata",
    )
    args = parser.parse_args(argv)

    try:
        manifest = build_all(
            sing_box_bin=args.sing_box,
            out_dir=args.out_dir,
            local_upstream_dir=args.local_upstream_dir,
            upstream_sha=args.upstream_sha,
            inject_invalid_entry=args.inject_invalid_entry or None,
            inject_target_file=args.inject_target_file,
        )
    except (RuleConversionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    changed = True
    if args.compare_rules_dir is not None:
        changed = compare_published_artifacts(args.out_dir / "dist", args.compare_rules_dir)
        print(f"[DIFF]    SRS artifacts changed: {changed}")

    is_drill = bool(args.inject_invalid_entry)
    publish_allowed = not is_drill
    if is_drill:
        print("[DRILL]   Simulated entry was injected; publishing is strictly disabled.")

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as f:
            f.write(f"changed={'true' if changed else 'false'}\n")
            f.write(f"publish_allowed={'true' if publish_allowed else 'false'}\n")
            f.write(f"upstream_sha={manifest['upstream_commit']}\n")
            f.write(f"sing_box_version={manifest['sing_box_version']}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
