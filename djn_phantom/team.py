"""Team LAN mode: passphrase-authenticated, encrypted synchronisation.

A small HTTP service a team runs on a trusted local network. Every payload
is encrypted with a key derived from the shared team passphrase and signed
with HMAC-SHA256; unauthenticated or tampered payloads are rejected.
Presence, per-challenge locks, notes and status are merged with a
last-writer-wins rule for status and a union rule for notes. Every merge
decision is written to a conflict log. The service binds to 127.0.0.1 by
default; binding to a network address requires explicit opt-in and prints
a clear warning, because the passphrase is then the only perimeter.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .vault import Vault

_SALT = b"djn-phantom/team-lan/v1"
LOCK_TTL = 900  # seconds


def _derive(passphrase: str) -> Vault:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Team passphrase must be at least 8 characters.")
    return Vault.from_passphrase(passphrase, _SALT, iterations=200_000)


def seal(passphrase: str, member: str, payload: dict) -> dict:
    vault = _derive(passphrase)
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    signature = hmac.new(vault._mac_key, member.encode() + b"." + body,
                         hashlib.sha256).hexdigest()
    return {"member": member, "payload": vault.encrypt(body.decode("utf-8")),
            "signature": signature}


def unseal(passphrase: str, envelope: dict) -> tuple[str, dict]:
    member = str(envelope.get("member") or "")
    if not member:
        raise ValueError("Missing team member name.")
    vault = _derive(passphrase)
    try:
        body = vault.decrypt(str(envelope.get("payload") or "")).encode("utf-8")
    except Exception as exc:
        raise ValueError("Team payload could not be decrypted "
                         "(wrong passphrase or tampering).") from exc
    expected = hmac.new(vault._mac_key, member.encode() + b"." + body,
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(envelope.get("signature") or "")):
        raise ValueError("Team payload signature verification failed.")
    return member, json.loads(body.decode("utf-8"))


class TeamState:
    """Merged team state held by the sync service."""

    def __init__(self):
        self.lock = threading.Lock()
        self.presence: dict[str, float] = {}
        self.locks: dict[str, dict] = {}
        self.challenges: dict[str, dict] = {}
        self.conflict_log: list[dict] = []

    def merge(self, member: str, payload: dict) -> dict:
        now = time.time()
        with self.lock:
            self.presence[member] = now
            for key, incoming in (payload.get("challenges") or {}).items():
                current = self.challenges.get(key)
                if current is None:
                    self.challenges[key] = {
                        "name": incoming.get("name", key),
                        "category": incoming.get("category", "misc"),
                        "points": incoming.get("points", 0),
                        "status": incoming.get("status", "not_started"),
                        "target": incoming.get("target", ""),
                        "notes": list(incoming.get("notes") or []),
                        "updated_at": incoming.get("updated_at", ""),
                        "updated_by": member,
                    }
                    continue
                # Notes: union, de-duplicated by body.
                known = {n.get("body") for n in current["notes"]}
                for note in incoming.get("notes") or []:
                    if note.get("body") not in known:
                        current["notes"].append(note)
                        known.add(note.get("body"))
                # Status: last writer wins, conflicts are logged.
                if incoming.get("updated_at", "") > current.get("updated_at", ""):
                    if incoming.get("status") != current.get("status"):
                        self.conflict_log.append({
                            "challenge": key, "field": "status",
                            "kept": incoming.get("status"),
                            "discarded": current.get("status"),
                            "by": member, "at": now})
                    current["status"] = incoming.get("status", current["status"])
                    current["updated_at"] = incoming.get("updated_at", "")
                    current["updated_by"] = member
                elif incoming.get("status") not in (None, current.get("status")):
                    self.conflict_log.append({
                        "challenge": key, "field": "status",
                        "kept": current.get("status"),
                        "discarded": incoming.get("status"),
                        "by": member, "at": now})
            for key, action in (payload.get("locks") or {}).items():
                held = self.locks.get(key)
                if action == "acquire":
                    if held is None or held["member"] == member \
                            or held["expires"] < now:
                        self.locks[key] = {"member": member,
                                           "expires": now + LOCK_TTL}
                    else:
                        self.conflict_log.append({
                            "challenge": key, "field": "lock",
                            "kept": held["member"], "discarded": member,
                            "by": member, "at": now})
                elif action == "release" and held and held["member"] == member:
                    self.locks.pop(key, None)
            self.locks = {k: v for k, v in self.locks.items()
                          if v["expires"] >= now}
            return self.snapshot(now)

    def snapshot(self, now: float | None = None) -> dict:
        now = now or time.time()
        return {
            "presence": sorted(m for m, seen in self.presence.items()
                               if now - seen < 300),
            "locks": {k: v["member"] for k, v in self.locks.items()
                      if v["expires"] >= now},
            "challenges": self.challenges,
            "conflict_log": self.conflict_log[-50:],
        }


class TeamServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, passphrase: str, allow_remote: bool = False):
        host = address[0]
        self.warning = ""
        if host not in ("127.0.0.1", "localhost", "::1"):
            if not allow_remote:
                raise ValueError(
                    "Refusing to bind the team service to a network address "
                    "without explicit opt-in (allow_remote).")
            self.warning = (
                "WARNING: the team service is reachable on the local "
                "network. Anyone who knows the team passphrase can read "
                "and modify synchronised notes and statuses. Use a strong "
                "passphrase and a trusted network only.")
        self.passphrase = passphrase
        self.state = TeamState()
        super().__init__(address, _TeamHandler)


class _TeamHandler(BaseHTTPRequestHandler):
    server: TeamServer

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        if self.path != "/team/sync":
            self._reply(404, {"error": "Not found."})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0:
                raise ValueError("Invalid Content-Length.")
            if length > 4 * 1024 * 1024:
                raise ValueError("Payload too large.")
            envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            member, payload = unseal(self.server.passphrase, envelope)
            merged = self.server.state.merge(member, payload)
            self._reply(200, seal(self.server.passphrase, "server", merged))
        except Exception as exc:
            self._reply(403, {"error": str(exc)})

    def _reply(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_team_server(passphrase: str, host: str = "127.0.0.1", port: int = 0,
                      allow_remote: bool = False) -> TeamServer:
    server = TeamServer((host, port), passphrase, allow_remote=allow_remote)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def export_state(store) -> dict:
    challenges = {}
    for ch in store.list_challenges():
        key = f"{ch.get('source') or 'local'}:{ch.get('external_id') or ch['name']}"
        challenges[key] = {
            "name": ch["name"], "category": ch["category"],
            "points": ch["points"], "status": ch["status"],
            "target": ch["target"], "updated_at": ch["updated_at"],
            "notes": [{"body": n["body"], "created_at": n["created_at"]}
                      for n in store.list_notes(ch["id"])],
        }
    return {"challenges": challenges}


def apply_state(store, state: dict) -> dict:
    """Merge a synchronised state into the local store."""
    created = updated = notes_added = 0
    by_name = {c["name"]: c for c in store.list_challenges()}
    for entry in (state.get("challenges") or {}).values():
        local = by_name.get(entry.get("name"))
        if local is None:
            cid = store.add_challenge(
                entry.get("name", "Untitled"), entry.get("category", "misc"),
                int(entry.get("points") or 0), status=entry.get("status", "not_started"),
                target=entry.get("target", ""), source="team")
            created += 1
            local = store.get_challenge(cid)
        elif entry.get("status") and entry["status"] != local["status"] \
                and entry.get("updated_at", "") > local["updated_at"]:
            store.update_status(local["id"], entry["status"])
            updated += 1
        known = {n["body"] for n in store.list_notes(local["id"])}
        for note in entry.get("notes") or []:
            if note.get("body") and note["body"] not in known:
                store.add_note(local["id"], note["body"])
                notes_added += 1
    return {"created": created, "updated": updated, "notes_added": notes_added}


def sync_with_server(base_url: str, passphrase: str, member: str,
                     payload: dict, timeout: int = 10) -> dict:
    envelope = seal(passphrase, member, payload)
    request = urllib.request.Request(
        base_url.rstrip("/") + "/team/sync",
        data=json.dumps(envelope).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        reply = json.loads(response.read().decode("utf-8"))
    _, merged = unseal(passphrase, reply)
    return merged
