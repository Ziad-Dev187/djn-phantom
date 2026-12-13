"""CTFd integration: API client using the operator's own access token.

The token is stored encrypted in the local vault (never plain text).
No connection is made except to the base URL the operator configures.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import urlparse


def _validate_base_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("CTFd base URL must be an http(s) URL, for example https://ctf.example.org")
    if parsed.username or parsed.password:
        raise ValueError("Do not embed credentials in the CTFd URL; use an access token.")
    return url


class CTFdClient:
    def __init__(self, base_url: str, token: str, timeout: int = 20, opener=None):
        self.base_url = _validate_base_url(base_url)
        if not token:
            raise ValueError("A CTFd access token is required.")
        self._token = token
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Authorization": f"Token {self._token}",
                     "Content-Type": "application/json",
                     "Accept": "application/json",
                     "User-Agent": "Djn-Phantom/1.2.0"})
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise ValueError(f"CTFd returned HTTP {exc.code} for {path}.") from exc
        except urllib.error.URLError as exc:
            raise ValueError(f"Could not reach CTFd: {exc.reason}") from exc
        try:
            result = json.loads(body) if body else {}
        except json.JSONDecodeError as exc:
            raise ValueError("CTFd returned a non-JSON response.") from exc
        if isinstance(result, dict) and result.get("success") is False:
            raise ValueError(f"CTFd rejected the request: {result.get('data') or result}")
        return result

    def list_challenges(self) -> list[dict]:
        result = self._request("GET", "/api/v1/challenges")
        return result.get("data") or []

    def challenge_detail(self, challenge_id: int) -> dict:
        result = self._request("GET", f"/api/v1/challenges/{int(challenge_id)}")
        return result.get("data") or {}

    def scoreboard(self) -> list[dict]:
        result = self._request("GET", "/api/v1/scoreboard")
        return result.get("data") or []

    def submit_flag(self, challenge_id: int, flag: str) -> dict:
        if not (flag or "").strip():
            raise ValueError("Flag is empty.")
        result = self._request("POST", "/api/v1/challenges/attempt",
                               {"challenge_id": int(challenge_id),
                                "submission": flag.strip()})
        data = result.get("data") or {}
        return {"status": data.get("status", "unknown"),
                "message": data.get("message", ""), "raw": data}


def configure(store, base_url: str, token: str) -> dict:
    base_url = _validate_base_url(base_url)
    if not token:
        raise ValueError("A CTFd access token is required.")
    store.set_meta("ctfd_base_url", base_url)
    store.set_secret("ctfd_token", token)
    return {"base_url": base_url, "token_stored": "encrypted"}


def client_from_store(store) -> CTFdClient:
    base_url = store.get_meta("ctfd_base_url", "")
    token = store.get_secret("ctfd_token")
    if not base_url or not token:
        raise ValueError("CTFd is not configured. Set the base URL and token first.")
    return CTFdClient(base_url, token)


def config_status(store) -> dict:
    return {"base_url": store.get_meta("ctfd_base_url", ""),
            "configured": bool(store.get_meta("ctfd_base_url", "")
                               and store.get_secret("ctfd_token"))}


def import_challenges(store, client: CTFdClient, fetch_details: bool = False) -> dict:
    """Import CTFd challenges into the local store, de-duplicated by external id."""
    created = updated = 0
    imported = []
    for entry in client.list_challenges():
        ext_id = str(entry.get("id", ""))
        detail = entry
        if fetch_details and ext_id:
            try:
                detail = {**entry, **client.challenge_detail(int(ext_id))}
            except ValueError:
                detail = entry
        tags = detail.get("tags") or []
        tag_text = ",".join(str(t.get("value", t)) if isinstance(t, dict) else str(t)
                            for t in tags)
        existing = store.find_challenge_by_external("ctfd", ext_id) if ext_id else None
        if existing:
            store.conn.execute(
                "UPDATE challenges SET name=?, category=?, points=?, tags=?, description=?"
                " WHERE id=?",
                (detail.get("name") or existing["name"],
                 detail.get("category") or existing["category"],
                 int(detail.get("value") or detail.get("points") or existing["points"]),
                 tag_text or existing.get("tags", ""),
                 detail.get("description") or existing.get("description", ""),
                 existing["id"]))
            store.conn.commit()
            cid = existing["id"]
            updated += 1
        else:
            cid = store.add_challenge(
                name=detail.get("name") or f"CTFd challenge {ext_id}",
                category=(detail.get("category") or "misc").lower(),
                points=int(detail.get("value") or detail.get("points") or 0),
                status="solved" if detail.get("solved_by_me") else "not_started",
                tags=tag_text, source="ctfd", external_id=ext_id,
                description=detail.get("description") or "")
            created += 1
        imported.append(cid)
    return {"created": created, "updated": updated, "challenge_ids": imported}


def submit_and_record(store, client: CTFdClient, challenge_id: int, flag: str) -> dict:
    """Record the attempt locally, submit to CTFd, and mark solved on success."""
    challenge = store.require_challenge(challenge_id)
    ext_id = challenge.get("external_id") or ""
    if challenge.get("source") != "ctfd" or not ext_id:
        raise ValueError("This challenge was not imported from CTFd; it has no CTFd id.")
    attempt = store.add_flag_attempt(challenge_id, flag)
    result = client.submit_flag(int(ext_id), flag)
    store.log_event(challenge_id, "ctfd_submission",
                    f"CTFd submission status: {result['status']}")
    if result["status"] in ("correct", "already_solved"):
        store.update_status(challenge_id, "solved")
    return {"attempt": attempt, "ctfd": result}
