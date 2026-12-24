"""Standard-library HTTP utilities with exponential-backoff retry for transient errors."""

from __future__ import annotations

import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from scripts.rules_config import UPSTREAM_BRANCH, UPSTREAM_OWNER, UPSTREAM_REPO

DEFAULT_USER_AGENT = "aethersailor-singbox-rules-builder/1.0"
RETRYABLE_HTTP_CODES = frozenset({408, 429, 500, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 30.0


def github_headers(user_agent: str = DEFAULT_USER_AGENT) -> dict[str, str]:
    headers = {
        "User-Agent": user_agent,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _retry_delay(
    attempt: int,
    backoff_base: float,
    exc: BaseException | None = None,
) -> float:
    if isinstance(exc, urllib.error.HTTPError) and exc.headers is not None:
        retry_after = exc.headers.get("Retry-After")
        if retry_after:
            try:
                parsed = float(retry_after.strip())
                if parsed >= 0:
                    return min(parsed, MAX_RETRY_AFTER_SECONDS)
            except ValueError:
                pass
    return float(backoff_base * (2 ** (attempt - 1)))


def http_request_bytes(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 30.0,
    max_attempts: int = 4,
    backoff_base: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bytes:
    """Perform an HTTP request with retry on transient network/5xx/429 failures."""
    if max_attempts < 1:
        raise ValueError(f"max_attempts must be >= 1, got {max_attempts}")

    req_headers = dict(headers) if headers is not None else {"User-Agent": DEFAULT_USER_AGENT}

    for attempt in range(1, max_attempts + 1):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if not (200 <= resp.status < 300):
                    raise RuntimeError(f"HTTP {resp.status} {method} {url}")
                return resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code in RETRYABLE_HTTP_CODES and attempt < max_attempts:
                delay = _retry_delay(attempt, backoff_base, exc)
                print(
                    f"[RETRY] HTTP {exc.code} on {method} {url} "
                    f"(attempt {attempt}/{max_attempts}), retrying in {delay:.1f}s...",
                    file=sys.stderr,
                )
                sleep_fn(delay)
                continue
            raise RuntimeError(f"HTTP {exc.code} fetching {url}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if method.upper() != "POST" and attempt < max_attempts:
                delay = _retry_delay(attempt, backoff_base)
                print(
                    f"[RETRY] Network error on {method} {url}: {reason} "
                    f"(attempt {attempt}/{max_attempts}), retrying in {delay:.1f}s...",
                    file=sys.stderr,
                )
                sleep_fn(delay)
                continue
            raise RuntimeError(f"Network error fetching {url}: {reason}") from exc

    raise RuntimeError(f"Exhausted {max_attempts} attempts fetching {url}")


def http_get_bytes(
    url: str,
    *,
    use_github_headers: bool = False,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 30.0,
    max_attempts: int = 4,
    backoff_base: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bytes:
    headers = github_headers(user_agent) if use_github_headers else {"User-Agent": user_agent}
    return http_request_bytes(
        url,
        method="GET",
        headers=headers,
        timeout=timeout,
        max_attempts=max_attempts,
        backoff_base=backoff_base,
        sleep_fn=sleep_fn,
    )


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    use_github_headers: bool = True,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 30.0,
    max_attempts: int = 4,
    backoff_base: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    headers = github_headers(user_agent) if use_github_headers else {"User-Agent": user_agent}
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    raw = http_request_bytes(
        url,
        method=method,
        headers=headers,
        data=data,
        timeout=timeout,
        max_attempts=max_attempts,
        backoff_base=backoff_base,
        sleep_fn=sleep_fn,
    )
    return json.loads(raw.decode("utf-8")) if raw else None


def resolve_upstream_commit_sha(
    owner: str = UPSTREAM_OWNER,
    repo: str = UPSTREAM_REPO,
    branch: str = UPSTREAM_BRANCH,
    *,
    max_attempts: int = 4,
    backoff_base: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    """Resolve the exact HEAD commit SHA of upstream branch so all rule files share one commit."""
    url = f"https://api.github.com/repos/{owner}/{repo}/commits/{branch}"
    data = json.loads(
        http_get_bytes(
            url,
            use_github_headers=True,
            max_attempts=max_attempts,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        ).decode("utf-8")
    )
    sha = data.get("sha")
    if not isinstance(sha, str) or len(sha) != 40:
        raise RuntimeError(f"Unexpected commit SHA payload from {url}: {data!r}")
    return sha
