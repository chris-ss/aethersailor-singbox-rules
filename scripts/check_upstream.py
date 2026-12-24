"""Stdlib-only fast-path check to skip redundant scheduled builds when upstream has not changed."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scripts.http_utils import resolve_upstream_commit_sha
from scripts.rules_config import (
    RULE_SPECS,
    SING_BOX_VERSION,
    UPSTREAM_BRANCH,
    UPSTREAM_OWNER,
    UPSTREAM_REPO,
)


def is_published_up_to_date(
    existing_rules_dir: Path,
    latest_sha: str,
    *,
    expected_sing_box_version: str = SING_BOX_VERSION,
) -> tuple[bool, str]:
    """Return (True, reason) only if published rules match latest_sha, compiler version, and all outputs."""
    manifest_path = existing_rules_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, "manifest.json missing in rules branch"

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"manifest.json unreadable: {exc}"

    if not isinstance(manifest, dict):
        return False, "manifest.json is not a JSON object"

    published_sha = manifest.get("upstream_commit")
    if published_sha != latest_sha:
        return False, f"upstream commit changed ({published_sha} -> {latest_sha})"

    published_ver = manifest.get("sing_box_version")
    if published_ver != expected_sing_box_version:
        return False, f"sing-box version changed ({published_ver} -> {expected_sing_box_version})"

    files = manifest.get("files")
    if not isinstance(files, list):
        return False, "manifest.json missing files list"

    expected_outputs = {spec.output_filename for spec in RULE_SPECS}
    published_outputs = {
        entry.get("output_file") for entry in files if isinstance(entry, dict)
    }
    if published_outputs != expected_outputs:
        return False, "published rule-set file list differs from RULE_SPECS"

    for filename in sorted(expected_outputs):
        artifact = existing_rules_dir / filename
        if not artifact.is_file() or artifact.stat().st_size == 0:
            return False, f"missing or empty published artifact: {filename}"

    notice = existing_rules_dir / "NOTICE.md"
    if not notice.is_file() or notice.stat().st_size == 0:
        return False, "NOTICE.md missing in rules branch"

    return True, f"already up to date at upstream {latest_sha[:12]}"


def should_run_build(
    *,
    existing_rules_dir: Path,
    latest_sha: str,
    event_name: str,
    expected_sing_box_version: str = SING_BOX_VERSION,
) -> tuple[bool, str]:
    """Decide whether the workflow should run the full build & verification pipeline."""
    if event_name != "schedule":
        return True, f"event '{event_name}' always runs full build and verification"

    up_to_date, reason = is_published_up_to_date(
        existing_rules_dir,
        latest_sha,
        expected_sing_box_version=expected_sing_box_version,
    )
    if up_to_date:
        return False, reason
    return True, reason


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Resolve upstream HEAD commit SHA and decide if scheduled build can be skipped."
    )
    parser.add_argument(
        "--existing-rules-dir",
        type=Path,
        required=True,
        help="Path to checked-out rules branch directory",
    )
    parser.add_argument(
        "--event-name",
        default="schedule",
        help="GitHub Actions event name (e.g. schedule, workflow_dispatch)",
    )
    parser.add_argument(
        "--upstream-sha",
        default=None,
        help="Optional pre-resolved upstream SHA (defaults to querying GitHub API)",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional GitHub Actions output file",
    )
    args = parser.parse_args(argv)

    try:
        latest_sha = args.upstream_sha or resolve_upstream_commit_sha(
            UPSTREAM_OWNER, UPSTREAM_REPO, UPSTREAM_BRANCH
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    should_build, reason = should_run_build(
        existing_rules_dir=args.existing_rules_dir,
        latest_sha=latest_sha,
        event_name=args.event_name,
    )
    print(f"[CHECK] Upstream HEAD: {UPSTREAM_OWNER}/{UPSTREAM_REPO}@{latest_sha}")
    print(f"[CHECK] should_build={should_build} ({reason})")

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as f:
            f.write(f"upstream_sha={latest_sha}\n")
            f.write(f"should_build={'true' if should_build else 'false'}\n")
            f.write(f"reason={reason}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
