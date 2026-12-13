"""HTTP lab: a confirmed request repeater with history, HAR import and diff.

Requests are sent only after explicit confirmation and only to the target
the user entered for their challenge. Cloud metadata addresses are blocked
by default. Response size and time are capped.
"""
from __future__ import annotations

import difflib
import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

MAX_RESPONSE = 2 * 1024 * 1024
BLOCKED_HOSTS = {
    "169.254.169.254", "metadata.google.internal", "metadata",
    "100.100.100.200", "fd00:ec2::254",
}
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_url(url: str, allow_metadata: bool = False) -> str:
    parsed = urlparse(url or "")
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")
    if not parsed.hostname:
        raise ValueError("URL has no host.")
    if parsed.hostname.lower() in BLOCKED_HOSTS and not allow_metadata:
        raise ValueError("Cloud metadata addresses are blocked by default.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not accepted; use headers.")
    return url


def send_request(method: str, url: str, headers: dict | None = None,
                 body: str = "", confirm: bool = False, timeout: int = 15,
                 allow_metadata: bool = False, store=None,
                 challenge_id: int | None = None, opener=None) -> dict:
    if not confirm:
        raise ValueError("Sending a request requires explicit confirmation.")
    method = (method or "GET").upper()
    if method not in METHODS:
        raise ValueError(f"Unsupported method: {method}")
    validate_url(url, allow_metadata=allow_metadata)
    timeout = max(1, min(int(timeout or 15), 60))
    data = body.encode("utf-8") if body and method not in ("GET", "HEAD") else None
    request = urllib.request.Request(url, data=data, method=method)
    for key, value in (headers or {}).items():
        if "\n" in str(key) or "\n" in str(value):
            raise ValueError("Header contains a newline.")
        request.add_header(str(key), str(value))
    request.add_header("User-Agent", "Djn-Phantom/1.2.0 HTTP Lab")
    opener = opener or urllib.request.build_opener(_NoRedirect)
    started = time.monotonic()
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            resp_headers = dict(response.headers.items())
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        raw = exc.read(MAX_RESPONSE + 1) if exc.fp else b""
    elapsed = int((time.monotonic() - started) * 1000)
    truncated = len(raw) > MAX_RESPONSE
    text = raw[:MAX_RESPONSE].decode("utf-8", "replace")
    result = {"method": method, "url": url, "status": status,
              "headers": resp_headers, "body": text,
              "elapsed_ms": elapsed, "truncated": truncated,
              "size": len(raw)}
    if store is not None:
        from datetime import datetime, timezone
        cur = store.conn.execute(
            "INSERT INTO http_history(challenge_id,method,url,request_headers,"
            "request_body,status,response_headers,response_body,elapsed_ms,"
            "created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (challenge_id, method, url, json.dumps(headers or {}),
             (body or "")[:200_000], status, json.dumps(resp_headers),
             text[:200_000], elapsed,
             datetime.now(timezone.utc).isoformat(timespec="seconds")))
        store.conn.commit()
        result["history_id"] = int(cur.lastrowid)
        if challenge_id is not None:
            store.log_event(challenge_id, "http_request",
                            f"{method} {url} -> {status} ({elapsed} ms)")
    return result


def list_history(store, limit: int = 50) -> list[dict]:
    rows = store.conn.execute(
        "SELECT * FROM http_history ORDER BY id DESC LIMIT ?",
        (max(1, min(int(limit), 200)),)).fetchall()
    out = []
    for row in rows:
        entry = dict(row)
        entry["request_headers"] = json.loads(entry["request_headers"] or "{}")
        entry["response_headers"] = json.loads(entry["response_headers"] or "{}")
        out.append(entry)
    return out


def compare_responses(first: dict, second: dict) -> dict:
    def header_lines(resp):
        return [f"{k}: {v}" for k, v in sorted(
            (resp.get("headers") or resp.get("response_headers") or {}).items())]
    body_diff = list(difflib.unified_diff(
        (first.get("body") or first.get("response_body") or "").splitlines(),
        (second.get("body") or second.get("response_body") or "").splitlines(),
        lineterm="", n=3))[:200]
    header_diff = list(difflib.unified_diff(
        header_lines(first), header_lines(second), lineterm="", n=1))[:100]
    return {"status": [first.get("status"), second.get("status")],
            "status_changed": first.get("status") != second.get("status"),
            "header_diff": header_diff, "body_diff": body_diff,
            "identical": not header_diff and not body_diff
            and first.get("status") == second.get("status")}


def import_har(data: bytes | str) -> list[dict]:
    """Parse a HAR export into repeater-ready requests. Nothing is sent."""
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    try:
        har = json.loads(data)
        entries = har["log"]["entries"]
    except Exception as exc:
        raise ValueError(f"Invalid HAR file: {exc}") from exc
    requests = []
    for entry in entries[:500]:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        requests.append({
            "method": req.get("method", "GET"), "url": req.get("url", ""),
            "headers": {h["name"]: h["value"]
                        for h in req.get("headers") or [] if "name" in h},
            "body": (req.get("postData") or {}).get("text", ""),
            "recorded_status": resp.get("status"),
        })
    return requests
