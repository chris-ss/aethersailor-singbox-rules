"""Unit tests for HTTP retries, upstream fast-path skip, alert issue manager, and workflow guards."""

from __future__ import annotations

import email.message
import io
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from scripts import alert_issue, check_upstream, http_utils, verify_srs
from scripts.rules_config import RULE_SPECS, SING_BOX_VERSION


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_: Any) -> None:
        return None


def _http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    if retry_after is not None:
        hdrs["Retry-After"] = retry_after
    return urllib.error.HTTPError(
        url="https://example.invalid/test",
        code=code,
        msg=f"HTTP {code}",
        hdrs=hdrs,
        fp=io.BytesIO(b""),
    )


class TestHttpRetry:
    def test_retries_transient_5xx_and_network_errors_with_backoff(self) -> None:
        sleeps: list[float] = []
        outcomes: list[Any] = [
            _http_error(503),
            urllib.error.URLError("temporary dns glitch"),
            _http_error(429, retry_after="3"),
            _FakeResponse(b"ok-bytes"),
        ]

        def fake_urlopen(_req: Any, timeout: float = 30.0) -> _FakeResponse:
            nxt = outcomes.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            data = http_utils.http_get_bytes(
                "https://example.invalid/test",
                max_attempts=4,
                backoff_base=1.0,
                sleep_fn=sleeps.append,
            )

        assert data == b"ok-bytes"
        assert sleeps == [1.0, 2.0, 3.0]

    def test_fails_fast_on_non_retryable_404(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def fake_urlopen(_req: Any, timeout: float = 30.0) -> _FakeResponse:
            nonlocal calls
            calls += 1
            raise _http_error(404)

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            with pytest.raises(RuntimeError, match="HTTP 404"):
                http_utils.http_get_bytes(
                    "https://example.invalid/missing",
                    max_attempts=4,
                    sleep_fn=sleeps.append,
                )

        assert calls == 1
        assert sleeps == []

    def test_raises_after_exhausting_retries(self) -> None:
        sleeps: list[float] = []

        def fake_urlopen(_req: Any, timeout: float = 30.0) -> _FakeResponse:
            raise _http_error(502)

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            with pytest.raises(RuntimeError, match="HTTP 502"):
                http_utils.http_get_bytes(
                    "https://example.invalid/badgw",
                    max_attempts=3,
                    backoff_base=0.5,
                    sleep_fn=sleeps.append,
                )

        assert sleeps == [0.5, 1.0]

    def test_download_from_base_url_uses_retry_helper(self, tmp_path: Path) -> None:
        seen_urls: list[str] = []

        def fake_get(url: str, **kwargs: Any) -> bytes:
            seen_urls.append(url)
            return b"payload"

        with mock.patch.object(verify_srs, "http_get_bytes", side_effect=fake_get):
            verify_srs.download_from_base_url("https://raw.example/rules/", tmp_path)

        assert len(seen_urls) == len(RULE_SPECS) + 1
        assert (tmp_path / "manifest.json").read_bytes() == b"payload"
        for spec in RULE_SPECS:
            assert (tmp_path / spec.output_filename).read_bytes() == b"payload"


def _seed_rules_dir(
    rules_dir: Path,
    *,
    sha: str = "a" * 40,
    sb_version: str = SING_BOX_VERSION,
) -> None:
    rules_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for spec in RULE_SPECS:
        (rules_dir / spec.output_filename).write_bytes(b"srs-data")
        files.append({"output_file": spec.output_filename})
    (rules_dir / "NOTICE.md").write_text("# Notice\n", encoding="utf-8")
    manifest = {
        "upstream_commit": sha,
        "sing_box_version": sb_version,
        "files": files,
    }
    (rules_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


class TestCheckUpstreamFastPath:
    def test_skips_scheduled_build_when_up_to_date(self, tmp_path: Path) -> None:
        sha = "a" * 40
        _seed_rules_dir(tmp_path, sha=sha)

        should_build, reason = check_upstream.should_run_build(
            existing_rules_dir=tmp_path,
            latest_sha=sha,
            event_name="schedule",
        )
        assert should_build is False
        assert sha[:12] in reason

    def test_workflow_dispatch_never_skips_even_when_up_to_date(self, tmp_path: Path) -> None:
        sha = "a" * 40
        _seed_rules_dir(tmp_path, sha=sha)

        should_build, _ = check_upstream.should_run_build(
            existing_rules_dir=tmp_path,
            latest_sha=sha,
            event_name="workflow_dispatch",
        )
        assert should_build is True

    def test_runs_build_when_upstream_sha_changes(self, tmp_path: Path) -> None:
        _seed_rules_dir(tmp_path, sha="a" * 40)
        should_build, _ = check_upstream.should_run_build(
            existing_rules_dir=tmp_path,
            latest_sha="b" * 40,
            event_name="schedule",
        )
        assert should_build is True

    def test_runs_build_when_sing_box_version_or_artifact_differs(self, tmp_path: Path) -> None:
        sha = "a" * 40
        _seed_rules_dir(tmp_path, sha=sha, sb_version="1.14.7")
        should_build, _ = check_upstream.should_run_build(
            existing_rules_dir=tmp_path,
            latest_sha=sha,
            event_name="schedule",
        )
        assert should_build is True

        d2 = tmp_path / "missing-srs"
        _seed_rules_dir(d2, sha=sha)
        (d2 / "tailscale-stun-ip.srs").unlink()
        should_build2, _ = check_upstream.should_run_build(
            existing_rules_dir=d2,
            latest_sha=sha,
            event_name="schedule",
        )
        assert should_build2 is True

    def test_cli_writes_github_outputs(self, tmp_path: Path) -> None:
        sha = "c" * 40
        rules_dir = tmp_path / "rules"
        _seed_rules_dir(rules_dir, sha=sha)
        gh_out = tmp_path / "gh_out.txt"

        rc = check_upstream.main(
            [
                "--existing-rules-dir",
                str(rules_dir),
                "--event-name",
                "schedule",
                "--upstream-sha",
                sha,
                "--github-output",
                str(gh_out),
            ]
        )
        assert rc == 0
        outputs = dict(
            line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line
        )
        assert outputs["upstream_sha"] == sha
        assert outputs["should_build"] == "false"


class TestAlertIssueManager:
    def test_creates_new_issue_when_none_open(self) -> None:
        calls: list[tuple[str, str, Any]] = []

        def fake_http_json(url: str, *, method: str = "GET", payload: Any = None, **kwargs: Any) -> Any:
            calls.append((method, url, payload))
            if method == "GET":
                return [
                    {"number": 1, "title": "Unrelated issue", "body": "hello"},
                    {"number": 2, "title": alert_issue.ALERT_TITLE, "body": "pr", "pull_request": {}},
                ]
            return {"number": 42}

        with mock.patch.object(alert_issue, "http_json", side_effect=fake_http_json):
            res = alert_issue.report_failure(
                "chris-ss/aethersailor-singbox-rules",
                run_url="https://github.com/chris-ss/aethersailor-singbox-rules/actions/runs/123",
                event_name="schedule",
                run_number="19",
                upstream_sha="d" * 40,
            )

        assert res["action"] == "created"
        assert res["issue_number"] == 42
        assert calls[1][0] == "POST"
        assert calls[1][1].endswith("/issues")
        assert alert_issue.ALERT_MARKER in calls[1][2]["body"]
        assert "d" * 40 in calls[1][2]["body"]

    def test_comments_on_existing_open_issue_instead_of_duplicating(self) -> None:
        calls: list[tuple[str, str, Any]] = []

        def fake_http_json(url: str, *, method: str = "GET", payload: Any = None, **kwargs: Any) -> Any:
            calls.append((method, url, payload))
            if method == "GET":
                return [
                    {"number": 7, "title": alert_issue.ALERT_TITLE, "body": alert_issue.ALERT_MARKER},
                ]
            return {"id": 999}

        with mock.patch.object(alert_issue, "http_json", side_effect=fake_http_json):
            res = alert_issue.report_failure(
                "chris-ss/aethersailor-singbox-rules",
                run_url="https://github.com/chris-ss/aethersailor-singbox-rules/actions/runs/124",
                event_name="schedule",
                run_number="20",
            )

        assert res["action"] == "commented"
        assert res["issue_number"] == 7
        assert calls[1][0] == "POST"
        assert calls[1][1].endswith("/issues/7/comments")

    def test_resolve_alerts_closes_open_alert_issues(self) -> None:
        calls: list[tuple[str, str, Any]] = []

        def fake_http_json(url: str, *, method: str = "GET", payload: Any = None, **kwargs: Any) -> Any:
            calls.append((method, url, payload))
            if method == "GET":
                return [
                    {"number": 7, "title": alert_issue.ALERT_TITLE, "body": alert_issue.ALERT_MARKER},
                ]
            return {}

        with mock.patch.object(alert_issue, "http_json", side_effect=fake_http_json):
            closed = alert_issue.resolve_alerts(
                "chris-ss/aethersailor-singbox-rules",
                run_url="https://github.com/chris-ss/aethersailor-singbox-rules/actions/runs/125",
                run_number="21",
            )

        assert closed == [7]
        assert calls[1][0] == "POST"
        assert calls[1][1].endswith("/issues/7/comments")
        assert calls[2][0] == "PATCH"
        assert calls[2][1].endswith("/issues/7")
        assert calls[2][2]["state"] == "closed"

    def test_resolve_alerts_is_noop_when_no_open_issue(self) -> None:
        calls: list[tuple[str, str, Any]] = []

        def fake_http_json(url: str, *, method: str = "GET", payload: Any = None, **kwargs: Any) -> Any:
            calls.append((method, url, payload))
            return []

        with mock.patch.object(alert_issue, "http_json", side_effect=fake_http_json):
            closed = alert_issue.resolve_alerts(
                "chris-ss/aethersailor-singbox-rules",
                run_url="https://github.com/chris-ss/aethersailor-singbox-rules/actions/runs/126",
                run_number="22",
                skipped=True,
            )

        assert closed == []
        assert len(calls) == 1


class TestWorkflowHardening:
    def test_workflows_have_timeouts_cache_and_alert_guards(self) -> None:
        root = Path(__file__).resolve().parents[1]
        update_wf = yaml.safe_load((root / ".github/workflows/update-rules.yml").read_text(encoding="utf-8"))
        ci_wf = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))

        assert update_wf["permissions"]["issues"] == "write"
        assert update_wf["permissions"]["contents"] == "write"
        assert update_wf["jobs"]["build-and-publish"]["timeout-minutes"] <= 15
        assert ci_wf["jobs"]["test"]["timeout-minutes"] <= 15

        update_steps = {s["name"]: s for s in update_wf["jobs"]["build-and-publish"]["steps"]}
        assert any("actions/cache@v4" == s.get("uses") for s in update_steps.values())
        assert any("actions/cache@v4" == s.get("uses") for s in ci_wf["jobs"]["test"]["steps"])

        fail_step = update_steps["Notify via GitHub Issue on failure"]
        assert "failure()" in fail_step["if"]
        assert "simulate_unknown_rule" in fail_step["if"]

        recover_step = update_steps["Close open alert Issue on recovery"]
        assert "success()" in recover_step["if"]
        assert "dry_run" in recover_step["if"]
        assert "simulate_unknown_rule" in recover_step["if"]
