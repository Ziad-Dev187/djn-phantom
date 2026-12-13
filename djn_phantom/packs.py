"""Challenge packs: export/import one complete challenge in a single file.

A pack is JSON. With a passphrase it is encrypted (vault construction,
PBKDF2-derived key, random salt in the envelope). Import validates the
schema strictly and rejects any path-like names, so a crafted pack cannot
write outside the database.
"""
from __future__ import annotations

import json
import secrets

from .vault import Vault

PACK_FORMAT = "djn-phantom-pack"
PACK_VERSION = 1
_MAX_NOTES = 5000


def export_pack(store, challenge_id: int, include_flags: bool = False,
                include_loot: bool = False, passphrase: str = "") -> dict:
    challenge = store.require_challenge(challenge_id)
    payload = {
        "challenge": {k: challenge.get(k, "") for k in
                      ("name", "category", "points", "flag_format", "status",
                       "target", "tags", "source", "external_id", "description")},
        "notes": [{"body": n["body"], "created_at": n["created_at"]}
                  for n in store.list_notes(challenge_id)],
        "timeline": [{"event": t["event"], "detail": t["detail"],
                      "created_at": t["created_at"]}
                     for t in store.list_timeline(challenge_id)],
        "fingerprints": [{"sha256": f["sha256"], "filename": f["filename"]}
                         for f in store.list_fingerprints(challenge_id)],
    }
    if include_flags:
        payload["flags"] = [f["flag"] for f in store.list_flags(challenge_id)]
    if include_loot:
        payload["loot"] = [{"kind": item["kind"], "label": item["label"],
                            "value": item["value"], "source": item["source"]}
                           for item in store.list_loot(challenge_id)]
    envelope = {"format": PACK_FORMAT, "version": PACK_VERSION,
                "encrypted": bool(passphrase)}
    if passphrase:
        salt = secrets.token_bytes(16)
        vault = Vault.from_passphrase(passphrase, salt)
        envelope["salt"] = salt.hex()
        envelope["payload"] = vault.encrypt(json.dumps(payload))
    else:
        envelope["payload"] = payload
    return envelope


def _check_safe_name(value: str, field: str) -> None:
    if any(part in value for part in ("..", "/", "\\", "\x00")):
        raise ValueError(f"Pack rejected: unsafe path-like value in {field}.")


def import_pack(store, envelope: dict, passphrase: str = "") -> int:
    if not isinstance(envelope, dict) or envelope.get("format") != PACK_FORMAT:
        raise ValueError("Not a Djn Phantom challenge pack.")
    if envelope.get("version") != PACK_VERSION:
        raise ValueError(f"Unsupported pack version: {envelope.get('version')}")
    if envelope.get("encrypted"):
        if not passphrase:
            raise ValueError("This pack is encrypted; a passphrase is required.")
        salt = bytes.fromhex(envelope.get("salt", ""))
        vault = Vault.from_passphrase(passphrase, salt)
        try:
            payload = json.loads(vault.decrypt(envelope.get("payload", "")))
        except Exception as exc:
            raise ValueError("Could not decrypt the pack (wrong passphrase or corruption).") from exc
    else:
        payload = envelope.get("payload")
    if not isinstance(payload, dict) or not isinstance(payload.get("challenge"), dict):
        raise ValueError("Pack payload is malformed.")
    ch = payload["challenge"]
    _check_safe_name(str(ch.get("name", "")), "challenge name")
    notes = payload.get("notes") or []
    if len(notes) > _MAX_NOTES:
        raise ValueError("Pack rejected: too many notes.")
    for fp in payload.get("fingerprints") or []:
        _check_safe_name(str(fp.get("filename", "")), "fingerprint filename")
    cid = store.add_challenge(
        name=str(ch.get("name") or "Imported challenge"),
        category=str(ch.get("category") or "misc"),
        points=int(ch.get("points") or 0),
        flag_format=str(ch.get("flag_format") or ""),
        status=ch.get("status") if ch.get("status") in
        ("not_started", "in_progress", "stuck", "solved") else "not_started",
        target=str(ch.get("target") or ""), tags=str(ch.get("tags") or ""),
        source="pack", external_id="",
        description=str(ch.get("description") or ""))
    for note in notes:
        if isinstance(note, dict) and str(note.get("body", "")).strip():
            store.add_note(cid, str(note["body"]))
    for event in payload.get("timeline") or []:
        if isinstance(event, dict):
            store.log_event(cid, str(event.get("event") or "imported"),
                            str(event.get("detail") or "")[:500])
    for fp in payload.get("fingerprints") or []:
        if isinstance(fp, dict) and fp.get("sha256"):
            store.add_fingerprint(cid, str(fp["sha256"]), str(fp.get("filename") or ""))
    for flag in payload.get("flags") or []:
        store.add_flag_attempt(cid, str(flag))
    for item in payload.get("loot") or []:
        if isinstance(item, dict) and item.get("value"):
            store.add_loot(cid, str(item.get("kind") or "other"), str(item["value"]),
                           label=str(item.get("label") or ""),
                           source=str(item.get("source") or "pack"))
    store.log_event(cid, "pack_imported", "Challenge imported from a pack.")
    return cid
