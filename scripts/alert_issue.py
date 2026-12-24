"""Stdlib-only GitHub Issue alerting for scheduled SRS rule update failures & recovery."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

from scripts.http_utils import http_json

ALERT_MARKER = "<!-- aethersailor-srs-update-alert -->"
ALERT_TITLE = "[Alert] SRS 规则自动更新失败"
CST = timezone(timedelta(hours=8))


def _format_now() -> str:
    now_utc = datetime.now(timezone.utc)
    now_cst = now_utc.astimezone(CST)
    return f"{now_cst.strftime('%Y-%m-%d %H:%M:%S')} (UTC+8) / {now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}"


def find_open_alert_issues(repo: str) -> list[dict[str, Any]]:
    """Return open alert issues matching ALERT_MARKER or ALERT_TITLE (excluding pull requests)."""
    url = f"https://api.github.com/repos/{repo}/issues?state=open&per_page=100"
    items = http_json(url, method="GET", use_github_headers=True)
    if not isinstance(items, list):
        return []
    matched: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or "pull_request" in item:
            continue
        body = item.get("body") or ""
        title = item.get("title") or ""
        if ALERT_MARKER in body or title == ALERT_TITLE:
            matched.append(item)
    return matched


def report_failure(
    repo: str,
    *,
    run_url: str,
    event_name: str,
    run_number: str,
    upstream_sha: str = "",
) -> dict[str, Any]:
    """Open a deduplicated alert issue or append a comment to the existing open alert issue."""
    ts = _format_now()
    sha_line = f"- **上游提交**: `{upstream_sha}`\n" if upstream_sha else ""
    open_issues = find_open_alert_issues(repo)

    if open_issues:
        issue = open_issues[0]
        number = issue["number"]
        comment_body = (
            f"### 持续失败记录（Run #{run_number}）\n\n"
            f"- **时间**: {ts}\n"
            f"- **触发方式**: `{event_name}`\n"
            f"{sha_line}"
            f"- **运行日志**: {run_url}\n\n"
            "若故障发生在发布前，线上 `rules` 分支仍保留上一套完整产物。\n"
        )
        res = http_json(
            f"https://api.github.com/repos/{repo}/issues/{number}/comments",
            method="POST",
            payload={"body": comment_body},
            use_github_headers=True,
        )
        print(f"[ALERT] Appended failure comment to existing issue #{number}")
        return {"action": "commented", "issue_number": number, "response": res}

    issue_body = (
        f"{ALERT_MARKER}\n"
        "## SRS 规则自动更新工作流运行失败\n\n"
        f"- **时间**: {ts}\n"
        f"- **运行编号**: Run #{run_number}\n"
        f"- **触发方式**: `{event_name}`\n"
        f"{sha_line}"
        f"- **运行日志**: {run_url}\n\n"
        "> 若构建在发布前失败，线上 `rules` 分支不会被修改，客户端订阅继续使用上一版完整产物。\n"
        "> 后续定时或手动正式运行恢复成功后，本 Issue 将自动关闭。\n"
    )
    res = http_json(
        f"https://api.github.com/repos/{repo}/issues",
        method="POST",
        payload={"title": ALERT_TITLE, "body": issue_body},
        use_github_headers=True,
    )
    number = res.get("number") if isinstance(res, dict) else None
    print(f"[ALERT] Opened new failure alert issue #{number}")
    return {"action": "created", "issue_number": number, "response": res}


def resolve_alerts(
    repo: str,
    *,
    run_url: str,
    run_number: str,
    skipped: bool = False,
) -> list[int]:
    """Close any open alert issues once the workflow succeeds again."""
    open_issues = find_open_alert_issues(repo)
    if not open_issues:
        print("[ALERT] No open failure alert issues to close.")
        return []

    ts = _format_now()
    note = "（上游无变更，快速检查通过）" if skipped else "（构建与校验全部通过）"
    closed: list[int] = []
    for issue in open_issues:
        number = int(issue["number"])
        comment_body = (
            f"✅ 自动更新工作流已恢复正常{note}。\n\n"
            f"- **时间**: {ts}\n"
            f"- **恢复运行**: [Run #{run_number}]({run_url})\n"
        )
        http_json(
            f"https://api.github.com/repos/{repo}/issues/{number}/comments",
            method="POST",
            payload={"body": comment_body},
            use_github_headers=True,
        )
        http_json(
            f"https://api.github.com/repos/{repo}/issues/{number}",
            method="PATCH",
            payload={"state": "closed", "state_reason": "completed"},
            use_github_headers=True,
        )
        closed.append(number)
        print(f"[ALERT] Closed recovered alert issue #{number}")
    return closed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage GitHub Issue alerts for workflow health.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_fail = sub.add_parser("fail", help="Open or update failure alert issue")
    p_fail.add_argument("--repo", required=True, help="owner/repo")
    p_fail.add_argument("--run-url", required=True)
    p_fail.add_argument("--event-name", default="schedule")
    p_fail.add_argument("--run-number", default="?")
    p_fail.add_argument("--upstream-sha", default="")

    p_rec = sub.add_parser("recover", help="Close open alert issues after a successful run")
    p_rec.add_argument("--repo", required=True, help="owner/repo")
    p_rec.add_argument("--run-url", required=True)
    p_rec.add_argument("--run-number", default="?")
    p_rec.add_argument("--skipped", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "fail":
            report_failure(
                args.repo,
                run_url=args.run_url,
                event_name=args.event_name,
                run_number=args.run_number,
                upstream_sha=args.upstream_sha,
            )
        else:
            resolve_alerts(
                args.repo,
                run_url=args.run_url,
                run_number=args.run_number,
                skipped=args.skipped,
            )
    except RuntimeError as exc:
        print(f"ERROR managing alert issue: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
