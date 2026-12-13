"""Global search, encrypted backup and restore, and keyboard shortcuts.

Search
------
``global_search`` searches challenges, notes, loot, snippets and
flashcards. It never reads meta secrets and never searches flag values.
Loot is matched against its label, kind, source and value, but results
contain only a masked representation of the value, never the value
itself. As defence in depth, every known flag and loot value is
scrubbed from all other result text before matching and excerpting, so
a credential copied into a note cannot leak through a search snippet,
not even partially at an excerpt boundary.

Backup
------
``export_backup`` serialises the core tables (challenges, notes,
timeline, flags, loot, and snippets and flashcards when those tables
exist) plus non-secret meta entries to JSON and encrypts the document
with a :class:`~djn_phantom.vault.Vault` derived from the caller's
passphrase and a fresh random salt (PBKDF2-HMAC-SHA256, 600,000
iterations). The vault construction is authenticated (AES-256-GCM when
available, otherwise encrypt-then-MAC), and the payload additionally
carries a SHA-256 digest of the tables for integrity verification.

Secret meta entries (``secret:*``) are **never exported**: encrypted
provider secrets stay in the originating store and must be re-entered
after a restore. The ``vault_salt`` meta entry is likewise excluded so
the destination store keeps its own key derivation. Both exclusions
are recorded inside the backup payload, and ``import_backup`` refuses
to import ``secret:*`` or ``vault_salt`` entries even from a crafted
backup.

``import_backup`` verifies the envelope, KDF parameters, ciphertext
authentication and payload digest before touching the database, then
applies the restore atomically in one transaction. A wrong passphrase
or any tampering raises ``ValueError`` and leaves the store unchanged.
With ``replace=False`` records are merged with fresh identifiers
(snippets de-duplicated by name, flashcards by content, flags by
hash); with ``replace=True`` existing core data is replaced while
secret meta entries and the vault salt are preserved. Flag and loot
values are re-encrypted with the destination store's vault.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets as _secrets
from datetime import datetime, timezone

from . import flashcards, snippets
from .vault import Vault

BACKUP_MAGIC = b"DJN-PHANTOM-BACKUP"
BACKUP_FORMAT = "djn-phantom-backup"
BACKUP_VERSION = 1
KDF_ITERATIONS = 600_000
_MIN_ITERATIONS = 100_000
_MAX_ITERATIONS = 2_000_000
_MAX_BACKUP_BYTES = 64 * 1024 * 1024
_MAX_ROWS_PER_TABLE = 100_000
_MAX_TOTAL_ROWS = 250_000
_MAX_TEXT = 2_000_000
_EXCLUDED_META = ("vault_salt",)
_STATUSES = ("not_started", "in_progress", "stuck", "solved")
_LOOT_KINDS = ("user", "password", "hash", "key", "token", "url", "other")


def keyboard_shortcuts() -> list[dict]:
    """Keyboard shortcuts for the local interface."""
    return [
        {"keys": "Ctrl+K", "action": "Open the command palette",
         "scope": "Global"},
        {"keys": "Ctrl+Shift+F", "action": "Open global search",
         "scope": "Global"},
        {"keys": "/", "action": "Focus the search field",
         "scope": "Global"},
        {"keys": "Ctrl+/", "action": "Show keyboard shortcuts",
         "scope": "Global"},
        {"keys": "Esc", "action": "Close the current dialog or palette",
         "scope": "Global"},
        {"keys": "Ctrl+Enter",
         "action": "Submit the current form or save the current note",
         "scope": "Forms"},
        {"keys": "Ctrl+S", "action": "Save the current note or snippet",
         "scope": "Editor"},
        {"keys": "Alt+C", "action": "Go to challenges", "scope": "Navigation"},
        {"keys": "Alt+L", "action": "Go to loot", "scope": "Navigation"},
        {"keys": "Alt+R", "action": "Open the report builder",
         "scope": "Navigation"},
        {"keys": "Alt+B", "action": "Open backup and restore",
         "scope": "Navigation"},
    ]


# ---------------------------------------------------------------- search

def _scrub_text(text: str, sensitive: list[str]) -> str:
    for value in sensitive:
        if value in text:
            text = text.replace(value, "***redacted***")
    return text


def _matches(haystack_lower: str, query_lower: str, terms: list[str]) -> bool:
    return query_lower in haystack_lower or all(
        term in haystack_lower for term in terms)


def _excerpt(text: str, query_lower: str, terms: list[str],
             width: int = 160) -> str:
    collapsed = " ".join(str(text).split())
    lowered = collapsed.lower()
    position = lowered.find(query_lower)
    if position < 0:
        for term in terms:
            position = lowered.find(term)
            if position >= 0:
                break
    if position < 0:
        return collapsed[:width] + ("…" if len(collapsed) > width else "")
    start = max(0, position - width // 3)
    end = min(len(collapsed), start + width)
    snippet = collapsed[start:end]
    if start > 0:
        snippet = "…" + snippet
    if end < len(collapsed):
        snippet += "…"
    return snippet


def global_search(store, query: str, limit: int = 50) -> list[dict]:
    """Search challenges, notes, masked loot, snippets and flashcards.

    Returns a list of result dictionaries with ``type``, ``id``,
    ``challenge_id``, ``title`` and ``snippet`` keys. Loot results add
    ``kind``, ``label`` and ``value_masked`` and never contain the loot
    value. Meta secrets and flag values are never searched or returned.
    """
    query = str(query or "").strip()[:500]
    if not query:
        return []
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50
    if limit <= 0:
        return []
    limit = min(limit, 500)
    query_lower = query.lower()
    terms = query_lower.split()

    challenges = store.list_challenges()
    loot = store.list_loot()
    sensitive = sorted(
        {str(item.get("value") or "") for item in loot
         if len(str(item.get("value") or "")) >= 4},
        key=len, reverse=True)
    for challenge in challenges:
        for flag in store.list_flags(challenge.get("id")):
            value = str(flag.get("flag") or "")
            if len(value) >= 4 and value not in sensitive:
                sensitive.append(value)
    sensitive.sort(key=len, reverse=True)

    def clean(value) -> str:
        return _scrub_text(str(value if value is not None else ""), sensitive)

    results: list[dict] = []

    def consider(result_type, record_id, challenge_id, title, fields):
        if len(results) >= limit:
            return
        cleaned_title = clean(title)
        cleaned_fields = [(name, clean(text)) for name, text in fields]
        haystack = "\n".join([cleaned_title]
                             + [text for _name, text in cleaned_fields])
        if not _matches(haystack.lower(), query_lower, terms):
            return
        snippet_source = cleaned_title
        for _name, text in cleaned_fields:
            if _matches(text.lower(), query_lower, terms):
                snippet_source = text
                break
        results.append({
            "type": result_type,
            "id": record_id,
            "challenge_id": challenge_id,
            "title": cleaned_title,
            "snippet": _excerpt(snippet_source, query_lower, terms),
        })

    for challenge in challenges:
        consider(
            "challenge", challenge.get("id"), challenge.get("id"),
            challenge.get("name", ""),
            [("category", challenge.get("category", "")),
             ("tags", challenge.get("tags", "")),
             ("target", challenge.get("target", "")),
             ("description", challenge.get("description", "")),
             ("status", challenge.get("status", ""))])
    for challenge in challenges:
        if len(results) >= limit:
            break
        for note in store.list_notes(challenge.get("id")):
            consider("note", note.get("id"), challenge.get("id"),
                     challenge.get("name", ""),
                     [("body", note.get("body", ""))])
    for item in loot:
        if len(results) >= limit:
            break
        value = str(item.get("value") or "")
        label = clean(item.get("label", ""))
        kind = str(item.get("kind") or "other")
        source = clean(item.get("source", ""))
        haystack = "\n".join((label, kind, source, value)).lower()
        if not _matches(haystack, query_lower, terms):
            continue
        masked = f"•••••••• (masked, {len(value)} characters)"
        results.append({
            "type": "loot",
            "id": item.get("id"),
            "challenge_id": item.get("challenge_id"),
            "title": label or f"{kind} loot",
            "snippet": f"{kind}: {masked}"
                       + (f" · source: {source}" if source else ""),
            "kind": kind,
            "label": label,
            "value_masked": masked,
        })
    for snippet in snippets.list_snippets(store):
        consider(
            "snippet", snippet.get("id"), None, snippet.get("name", ""),
            [("body", snippet.get("body", "")),
             ("tags", snippet.get("tags", "")),
             ("description", snippet.get("description", "")),
             ("language", snippet.get("language", ""))])
    for card in flashcards.list_cards(store, limit=5000):
        consider(
            "flashcard", card.get("id"), None, card.get("front", ""),
            [("front", card.get("front", "")),
             ("back", card.get("back", "")),
             ("tags", card.get("tags", "")),
             ("source", card.get("source", ""))])
    return results[:limit]


# ---------------------------------------------------------------- backup

def _table_exists(store, name: str) -> bool:
    row = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone()
    return row is not None


def _rows(store, table: str) -> list[dict]:
    return [dict(row) for row in
            store.conn.execute(f"SELECT * FROM {table} ORDER BY id")]


def _canonical_tables(tables: dict) -> bytes:
    return json.dumps(tables, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def export_backup(store, passphrase: str) -> bytes:
    """Export an encrypted, integrity-protected backup of the store.

    Secret meta entries (``secret:*``) and the vault salt are excluded
    by design; see the module docstring. The returned bytes are the
    complete backup file content.
    """
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("A non-empty backup passphrase is required.")
    challenges = store.list_challenges()
    notes: list[dict] = []
    timeline: list[dict] = []
    flags: list[dict] = []
    for challenge in challenges:
        cid = challenge.get("id")
        notes.extend(store.list_notes(cid))
        timeline.extend(store.list_timeline(cid))
        flags.extend(store.list_flags(cid))
    tables = {
        "challenges": [{k: v for k, v in challenge.items()
                        if k not in ("flag_count", "note_count")}
                       for challenge in challenges],
        "notes": notes,
        "timeline": timeline,
        "flags": flags,
        "loot": store.list_loot(),
        "snippets": _rows(store, "snippets")
                    if _table_exists(store, "snippets") else [],
        "flashcards": _rows(store, "flashcards")
                      if _table_exists(store, "flashcards") else [],
        "meta": [],
    }
    excluded_secret_count = 0
    for row in store.conn.execute("SELECT key, value FROM meta ORDER BY key"):
        key, value = row[0], row[1]
        if key.startswith("secret:"):
            excluded_secret_count += 1
            continue
        if key in _EXCLUDED_META:
            continue
        tables["meta"].append({"key": key, "value": value})
    payload = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tables": tables,
        "counts": {name: len(rows) for name, rows in tables.items()},
        "excluded": [
            "secret:* meta entries (encrypted provider secrets are "
            "never exported; re-enter them after a restore)",
            "vault_salt meta entry (the destination store keeps its own)",
        ],
        "excluded_secret_meta_count": excluded_secret_count,
        "payload_sha256": hashlib.sha256(
            _canonical_tables(tables)).hexdigest(),
    }
    salt = _secrets.token_bytes(32)
    vault = Vault.from_passphrase(passphrase, salt,
                                  iterations=KDF_ITERATIONS)
    ciphertext = vault.encrypt(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    header = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "kdf": "pbkdf2-sha256",
        "iterations": KDF_ITERATIONS,
        "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
        "cipher": "vault-enc-v1",
    }
    return (BACKUP_MAGIC + b"\n"
            + json.dumps(header, separators=(",", ":")).encode("ascii")
            + b"\n" + ciphertext.encode("ascii") + b"\n")


def backup_metadata(data: bytes) -> dict:
    """Read the unencrypted backup envelope header (no passphrase needed)."""
    header, _ciphertext = _parse_envelope(data)
    return {key: header[key] for key in
            ("format", "version", "kdf", "iterations", "cipher")}


def _parse_envelope(data: bytes) -> tuple[dict, str]:
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("Backup data is empty.")
    if len(data) > _MAX_BACKUP_BYTES:
        raise ValueError("Backup exceeds the maximum accepted size.")
    parts = bytes(data).split(b"\n", 2)
    if len(parts) != 3 or parts[0].strip() != BACKUP_MAGIC:
        raise ValueError("Not a Djn Phantom backup file.")
    try:
        header = json.loads(parts[1].decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Backup header is corrupted.") from exc
    if not isinstance(header, dict) \
            or header.get("format") != BACKUP_FORMAT \
            or header.get("version") != BACKUP_VERSION \
            or header.get("kdf") != "pbkdf2-sha256" \
            or header.get("cipher") != "vault-enc-v1":
        raise ValueError("Unsupported backup format or version.")
    iterations = header.get("iterations")
    if not isinstance(iterations, int) or isinstance(iterations, bool) \
            or not (_MIN_ITERATIONS <= iterations <= _MAX_ITERATIONS):
        raise ValueError("Backup KDF parameters are out of range.")
    try:
        salt = base64.urlsafe_b64decode(
            str(header.get("salt") or "").encode("ascii"))
    except Exception as exc:
        raise ValueError("Backup salt is corrupted.") from exc
    if not (16 <= len(salt) <= 64):
        raise ValueError("Backup salt is corrupted.")
    header["_salt_bytes"] = salt
    try:
        ciphertext = parts[2].strip().decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Backup payload is corrupted.") from exc
    # The vault returns unprefixed values unchanged for legacy migration;
    # a backup must always carry authenticated ciphertext.
    if not ciphertext.startswith("enc:v1:"):
        raise ValueError("Backup payload is not encrypted.")
    return header, ciphertext


def _decrypt_payload(data: bytes, passphrase: str) -> dict:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("A non-empty backup passphrase is required.")
    header, ciphertext = _parse_envelope(data)
    vault = Vault.from_passphrase(passphrase, header["_salt_bytes"],
                                  iterations=header["iterations"])
    try:
        plaintext = vault.decrypt(ciphertext)
    except Exception as exc:
        raise ValueError(
            "Backup could not be decrypted: wrong passphrase or the "
            "backup has been corrupted or tampered with.") from exc
    try:
        payload = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise ValueError("Backup payload is not valid JSON.") from exc
    if not isinstance(payload, dict) \
            or payload.get("format") != BACKUP_FORMAT \
            or payload.get("version") != BACKUP_VERSION \
            or not isinstance(payload.get("tables"), dict):
        raise ValueError("Backup payload format is not recognised.")
    digest = hashlib.sha256(_canonical_tables(payload["tables"])).hexdigest()
    if not _secrets.compare_digest(digest,
                                   str(payload.get("payload_sha256") or "")):
        raise ValueError(
            "Backup integrity verification failed: the payload digest "
            "does not match.")
    return payload


def _text(value, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value)[:limit]


def _integer(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _timestamp(value) -> str:
    text = _text(value, 64).strip()
    return text or datetime.now(timezone.utc).isoformat(timespec="seconds")


def _validated_tables(payload: dict) -> dict:
    tables = payload["tables"]
    cleaned: dict[str, list[dict]] = {}
    total = 0
    for name in ("challenges", "notes", "timeline", "flags", "loot",
                 "snippets", "flashcards", "meta"):
        rows = tables.get(name, [])
        if not isinstance(rows, list) \
                or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f"Backup table '{name}' is malformed.")
        if len(rows) > _MAX_ROWS_PER_TABLE:
            raise ValueError(f"Backup table '{name}' is too large.")
        total += len(rows)
        cleaned[name] = rows
    if total > _MAX_TOTAL_ROWS:
        raise ValueError("Backup contains too many records.")
    return cleaned


def import_backup(store, data: bytes, passphrase: str,
                  replace: bool = False) -> dict:
    """Restore a backup created by :func:`export_backup`.

    Verifies authentication and integrity before modifying the store
    and applies the restore atomically. Returns inserted counts per
    table plus a ``skipped`` breakdown. Secret meta entries are never
    imported, even if present in a crafted backup.
    """
    payload = _decrypt_payload(data, passphrase)
    tables = _validated_tables(payload)

    # Clean and validate every record before touching the database.
    challenges = []
    for row in tables["challenges"]:
        name = _text(row.get("name"), 1000).strip()
        if not name:
            raise ValueError("Backup contains a challenge without a name.")
        flag_format = _text(row.get("flag_format"), 1000)
        if flag_format:
            try:
                re.compile(flag_format)
            except re.error:
                flag_format = ""
        status = _text(row.get("status"), 32)
        challenges.append({
            "old_id": row.get("id"),
            "name": name,
            "category": _text(row.get("category"), 200) or "misc",
            "points": max(0, min(_integer(row.get("points")), 10 ** 9)),
            "flag_format": flag_format,
            "status": status if status in _STATUSES else "not_started",
            "target": _text(row.get("target"), 2000),
            "created_at": _timestamp(row.get("created_at")),
            "updated_at": _timestamp(row.get("updated_at")),
            "started_at": _text(row.get("started_at"), 64) or None,
            "solved_at": _text(row.get("solved_at"), 64) or None,
            "tags": _text(row.get("tags"), 2000),
            "source": _text(row.get("source"), 200),
            "external_id": _text(row.get("external_id"), 500),
            "description": _text(row.get("description")),
        })

    snippets.ensure_schema(store)
    flashcards.ensure_schema(store)
    counts = {name: 0 for name in
              ("challenges", "notes", "timeline", "flags", "loot",
               "snippets", "flashcards", "meta")}
    skipped = {name: 0 for name in counts}
    skipped["secret_meta"] = 0

    with store.conn:
        if replace:
            for table in ("flashcards", "snippets", "loot", "flags",
                          "timeline", "notes", "challenges"):
                store.conn.execute(f"DELETE FROM {table}")
            store.conn.execute(
                "DELETE FROM meta WHERE key NOT LIKE 'secret:%' "
                "AND key != 'vault_salt'")

        id_map: dict = {}
        for challenge in challenges:
            values = (challenge["name"], challenge["category"],
                      challenge["points"], challenge["flag_format"],
                      challenge["status"], challenge["target"],
                      challenge["created_at"], challenge["updated_at"],
                      challenge["started_at"], challenge["solved_at"],
                      challenge["tags"], challenge["source"],
                      challenge["external_id"], challenge["description"])
            old_id = challenge["old_id"]
            if replace and isinstance(old_id, int) \
                    and not isinstance(old_id, bool) and old_id > 0 \
                    and old_id not in id_map.values():
                cursor = store.conn.execute(
                    "INSERT INTO challenges(id,name,category,points,"
                    "flag_format,status,target,created_at,updated_at,"
                    "started_at,solved_at,tags,source,external_id,"
                    "description) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (old_id,) + values)
            else:
                cursor = store.conn.execute(
                    "INSERT INTO challenges(name,category,points,"
                    "flag_format,status,target,created_at,updated_at,"
                    "started_at,solved_at,tags,source,external_id,"
                    "description) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    values)
            id_map[old_id] = int(cursor.lastrowid)
            counts["challenges"] += 1

        for row in tables["notes"]:
            cid = id_map.get(row.get("challenge_id"))
            body = _text(row.get("body"))
            if cid is None or not body.strip():
                skipped["notes"] += 1
                continue
            store.conn.execute(
                "INSERT INTO notes(challenge_id,body,created_at) "
                "VALUES(?,?,?)",
                (cid, body, _timestamp(row.get("created_at"))))
            counts["notes"] += 1

        for row in tables["timeline"]:
            cid = id_map.get(row.get("challenge_id"))
            event = _text(row.get("event"), 200).strip()
            if cid is None or not event:
                skipped["timeline"] += 1
                continue
            store.conn.execute(
                "INSERT INTO timeline(challenge_id,event,detail,created_at) "
                "VALUES(?,?,?,?)",
                (cid, event, _text(row.get("detail")),
                 _timestamp(row.get("created_at"))))
            counts["timeline"] += 1

        for row in tables["flags"]:
            cid = id_map.get(row.get("challenge_id"))
            flag = _text(row.get("flag"), 10000).strip()
            if cid is None or not flag:
                skipped["flags"] += 1
                continue
            flag_hash = hashlib.sha256(flag.encode("utf-8")).hexdigest()
            existing = store.conn.execute(
                "SELECT 1 FROM flags WHERE challenge_id=? AND flag_hash=?",
                (cid, flag_hash)).fetchone()
            if existing:
                skipped["flags"] += 1
                continue
            matches = row.get("matches_format")
            store.conn.execute(
                "INSERT INTO flags(challenge_id,flag,flag_hash,"
                "matches_format,submitted_at) VALUES(?,?,?,?,?)",
                (cid, store.vault.encrypt(flag), flag_hash,
                 matches if matches in (0, 1) else None,
                 _timestamp(row.get("submitted_at"))))
            counts["flags"] += 1

        for row in tables["loot"]:
            value = _text(row.get("value"), 100000).strip()
            if not value:
                skipped["loot"] += 1
                continue
            kind = _text(row.get("kind"), 32)
            store.conn.execute(
                "INSERT INTO loot(challenge_id,kind,label,value,source,"
                "created_at) VALUES(?,?,?,?,?,?)",
                (id_map.get(row.get("challenge_id")),
                 kind if kind in _LOOT_KINDS else "other",
                 _text(row.get("label"), 1000),
                 store.vault.encrypt(value),
                 _text(row.get("source"), 2000),
                 _timestamp(row.get("created_at"))))
            counts["loot"] += 1

        existing_snippets = {row[0] for row in store.conn.execute(
            "SELECT name FROM snippets")}
        for row in tables["snippets"]:
            name = _text(row.get("name"), 500).strip()
            body = _text(row.get("body"))
            if not name or not body.strip() or name in existing_snippets:
                skipped["snippets"] += 1
                continue
            now = _timestamp(row.get("updated_at"))
            store.conn.execute(
                "INSERT INTO snippets(name,language,body,tags,description,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                (name, _text(row.get("language"), 100) or "shell", body,
                 _text(row.get("tags"), 2000),
                 _text(row.get("description")),
                 _timestamp(row.get("created_at")), now))
            existing_snippets.add(name)
            counts["snippets"] += 1

        existing_cards = {(row[0], row[1], row[2]) for row in
                          store.conn.execute(
                              "SELECT front, back, source FROM flashcards")}
        for row in tables["flashcards"]:
            front = _text(row.get("front"), 10000).strip()
            back = _text(row.get("back"))
            source = _text(row.get("source"), 500)
            if not front or not back.strip() \
                    or (front, back, source) in existing_cards:
                skipped["flashcards"] += 1
                continue
            try:
                ease = max(1.3, min(float(row.get("ease", 2.5)), 10.0))
            except (TypeError, ValueError):
                ease = 2.5
            store.conn.execute(
                "INSERT INTO flashcards(front,back,tags,source,ease,"
                "interval_days,repetitions,due_at,created_at,"
                "last_reviewed_at,lapses) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (front, back, _text(row.get("tags"), 2000), source, ease,
                 max(0, _integer(row.get("interval_days"))),
                 max(0, _integer(row.get("repetitions"))),
                 _timestamp(row.get("due_at")),
                 _timestamp(row.get("created_at")),
                 _text(row.get("last_reviewed_at"), 64) or None,
                 max(0, _integer(row.get("lapses")))))
            existing_cards.add((front, back, source))
            counts["flashcards"] += 1

        for row in tables["meta"]:
            key = _text(row.get("key"), 500).strip()
            if not key:
                skipped["meta"] += 1
                continue
            if key.startswith("secret:") or key in _EXCLUDED_META:
                # Never import secret material or another store's salt,
                # even from a crafted backup.
                skipped["secret_meta"] += 1
                continue
            cursor = store.conn.execute(
                "INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)",
                (key, _text(row.get("value"))))
            if cursor.rowcount:
                counts["meta"] += 1
            else:
                skipped["meta"] += 1

    result = dict(counts)
    result["skipped"] = skipped
    result["replace"] = bool(replace)
    result["total"] = sum(counts.values())
    result["excluded_secret_meta_count"] = _integer(
        payload.get("excluded_secret_meta_count"))
    return result
