"""Djn Phantom core: local SQLite storage for challenges, notes, flags and loot."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .vault import Vault, ensure_private_dir

STATUSES = ("not_started", "in_progress", "stuck", "solved")
STATUS_LABELS = {
    "not_started": "Not started",
    "in_progress": "In progress",
    "stuck": "Stuck",
    "solved": "Solved",
}
LOOT_KINDS = ("user", "password", "hash", "key", "token", "url", "other")


def default_db_path() -> Path:
    env = os.environ.get("DJN_PHANTOM_DB")
    if env:
        return Path(env).expanduser()
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "djn-phantom" / "phantom.db"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    """One local store for all challenge data."""

    def __init__(self, path: str | Path | None = None, vault: Vault | None = None):
        self.path = Path(path).expanduser() if path else default_db_path()
        if str(self.path) != ":memory:":
            ensure_private_dir(self.path.parent)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()
        if str(self.path) != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        # Encryption vault: user passphrase or local device key (600)
        self.vault = vault or Vault.default(self._vault_salt(),
                                            key_path=self._device_key_path())

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'misc',
                points INTEGER NOT NULL DEFAULT 0,
                flag_format TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'not_started',
                target TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                started_at TEXT,
                solved_at TEXT
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS timeline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                event TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS flags (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                flag TEXT NOT NULL,
                matches_format INTEGER,
                submitted_at TEXT NOT NULL,
                UNIQUE(challenge_id, flag)
            );
            CREATE TABLE IF NOT EXISTS loot (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER REFERENCES challenges(id) ON DELETE CASCADE,
                kind TEXT NOT NULL DEFAULT 'other',
                label TEXT NOT NULL DEFAULT '',
                value TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        self.conn.commit()
        # Migration: flag hash column for dedup without storing it in plain text
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(flags)")}
        if "flag_hash" not in cols:
            self.conn.execute("ALTER TABLE flags ADD COLUMN flag_hash TEXT NOT NULL DEFAULT ''")
            self.conn.commit()
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        # v0.2.0 migrations: tags / external identity on challenges
        ccols = {r[1] for r in self.conn.execute("PRAGMA table_info(challenges)")}
        for col, ddl in (("tags", "ALTER TABLE challenges ADD COLUMN tags TEXT NOT NULL DEFAULT ''"),
                         ("source", "ALTER TABLE challenges ADD COLUMN source TEXT NOT NULL DEFAULT ''"),
                         ("external_id", "ALTER TABLE challenges ADD COLUMN external_id TEXT NOT NULL DEFAULT ''"),
                         ("description", "ALTER TABLE challenges ADD COLUMN description TEXT NOT NULL DEFAULT ''")):
            if col not in ccols:
                self.conn.execute(ddl)
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS crack_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER REFERENCES challenges(id) ON DELETE SET NULL,
                tool TEXT NOT NULL, hash_value TEXT NOT NULL, hash_format TEXT NOT NULL DEFAULT '',
                wordlist TEXT NOT NULL DEFAULT '', command TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'pending', output TEXT NOT NULL DEFAULT '',
                cracked TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oob_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                method TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL DEFAULT '',
                headers TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
                remote TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS training_progress (
                challenge_key TEXT PRIMARY KEY, solved_at TEXT NOT NULL,
                xp INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS http_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER REFERENCES challenges(id) ON DELETE SET NULL,
                method TEXT NOT NULL, url TEXT NOT NULL,
                request_headers TEXT NOT NULL DEFAULT '{}',
                request_body TEXT NOT NULL DEFAULT '',
                status INTEGER, response_headers TEXT NOT NULL DEFAULT '{}',
                response_body TEXT NOT NULL DEFAULT '',
                elapsed_ms INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recipes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE, steps TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sync_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                member TEXT NOT NULL DEFAULT '', event TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cred_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER REFERENCES challenges(id) ON DELETE CASCADE,
                service TEXT NOT NULL, target TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                password_loot_id INTEGER, status TEXT NOT NULL DEFAULT 'planned',
                detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                sha256 TEXT NOT NULL, filename TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, UNIQUE(challenge_id, sha256)
            );
            """
        )
        self.conn.commit()

    def _device_key_path(self) -> Path | None:
        if str(self.path) == ":memory:":
            return Path(os.environ.get("TMPDIR", "/tmp")) / "djn-phantom-test-device.key"
        return self.path.parent / "device.key"

    def _vault_salt(self) -> bytes:
        row = self.conn.execute("SELECT value FROM meta WHERE key='vault_salt'").fetchone()
        if row:
            return bytes.fromhex(row[0])
        salt = secrets.token_bytes(16)
        self.conn.execute("INSERT INTO meta(key,value) VALUES('vault_salt',?)", (salt.hex(),))
        self.conn.commit()
        return salt

    # ---------- challenges ----------
    def add_challenge(self, name, category="misc", points=0, flag_format="",
                      status="not_started", target="", tags="", source="",
                      external_id="", description="") -> int:
        name = (name or "").strip()
        if not name:
            raise ValueError("Challenge name is required")
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")
        if flag_format:
            re.compile(flag_format)  # raises re.error if the pattern is invalid
        now = _now()
        cur = self.conn.execute(
            "INSERT INTO challenges(name,category,points,flag_format,status,target,"
            "created_at,updated_at,started_at,solved_at,tags,source,external_id,description)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, category or "misc", int(points or 0), flag_format or "", status,
             target or "", now, now,
             now if status in ("in_progress", "stuck", "solved") else None,
             now if status == "solved" else None,
             tags or "", source or "", str(external_id or ""), description or ""),
        )
        self.conn.commit()
        cid = int(cur.lastrowid)
        self.log_event(cid, "challenge_created", f"Created challenge '{name}' ({category})")
        return cid

    def list_challenges(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM flags f WHERE f.challenge_id=c.id) AS flag_count,"
            " (SELECT COUNT(*) FROM notes n WHERE n.challenge_id=c.id) AS note_count"
            " FROM challenges c ORDER BY c.id DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_challenge(self, challenge_id: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM challenges WHERE id=?", (int(challenge_id),)
        ).fetchone()
        return dict(row) if row else None

    def require_challenge(self, challenge_id: int) -> dict:
        ch = self.get_challenge(challenge_id)
        if ch is None:
            raise ValueError(f"No challenge with id {challenge_id}")
        return ch

    def update_status(self, challenge_id: int, status: str) -> dict:
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")
        ch = self.require_challenge(challenge_id)
        now = _now()
        started = ch["started_at"] or (now if status != "not_started" else None)
        solved = now if status == "solved" else ch["solved_at"]
        self.conn.execute(
            "UPDATE challenges SET status=?, updated_at=?, started_at=?, solved_at=? WHERE id=?",
            (status, now, started, solved, int(challenge_id)),
        )
        self.conn.commit()
        self.log_event(challenge_id, "status_changed", f"Status -> {STATUS_LABELS[status]}")
        return self.require_challenge(challenge_id)

    def delete_challenge(self, challenge_id: int) -> bool:
        cur = self.conn.execute("DELETE FROM challenges WHERE id=?", (int(challenge_id),))
        self.conn.commit()
        return cur.rowcount > 0

    # ---------- notes / timeline ----------
    def add_note(self, challenge_id: int, body: str) -> int:
        self.require_challenge(challenge_id)
        body = (body or "").strip()
        if not body:
            raise ValueError("Note is empty")
        cur = self.conn.execute(
            "INSERT INTO notes(challenge_id,body,created_at) VALUES(?,?,?)",
            (int(challenge_id), body, _now()),
        )
        self.conn.commit()
        self.log_event(challenge_id, "note_added", body[:120])
        return int(cur.lastrowid)

    def list_notes(self, challenge_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM notes WHERE challenge_id=? ORDER BY id", (int(challenge_id),)
        ).fetchall()
        return [dict(r) for r in rows]

    def log_event(self, challenge_id: int, event: str, detail: str = "") -> int:
        cur = self.conn.execute(
            "INSERT INTO timeline(challenge_id,event,detail,created_at) VALUES(?,?,?,?)",
            (int(challenge_id), event, detail or "", _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_timeline(self, challenge_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM timeline WHERE challenge_id=? ORDER BY id", (int(challenge_id),)
        ).fetchall()
        return [dict(r) for r in rows]

    # ---------- flags ----------
    def add_flag_attempt(self, challenge_id: int, flag: str) -> dict:
        """Record a flag attempt; duplicate=True if the same flag was already recorded."""
        ch = self.require_challenge(challenge_id)
        flag = (flag or "").strip()
        if not flag:
            raise ValueError("Flag is empty")
        matches = None
        if ch["flag_format"]:
            matches = 1 if re.fullmatch(ch["flag_format"], flag) or re.search(
                ch["flag_format"], flag) else 0
        flag_hash = hashlib.sha256(flag.encode("utf-8")).hexdigest()
        existing = self.conn.execute(
            "SELECT id FROM flags WHERE challenge_id=? AND flag_hash=?",
            (int(challenge_id), flag_hash)).fetchone()
        if existing:
            return {"id": int(existing[0]), "flag": flag, "duplicate": True,
                    "matches_format": bool(matches) if matches is not None else None}
        try:
            cur = self.conn.execute(
                "INSERT INTO flags(challenge_id,flag,flag_hash,matches_format,submitted_at)"
                " VALUES(?,?,?,?,?)",
                (int(challenge_id), self.vault.encrypt(flag), flag_hash, matches, _now()),
            )
            self.conn.commit()
            fid = int(cur.lastrowid)
            duplicate = False
        except sqlite3.IntegrityError:
            row = self.conn.execute(
                "SELECT id FROM flags WHERE challenge_id=? AND flag_hash=?",
                (int(challenge_id), flag_hash),
            ).fetchone()
            fid = int(row["id"])
            duplicate = True
        if not duplicate:
            self.log_event(challenge_id, "flag_attempt",
                           "Flag recorded" + (" (matches format)" if matches == 1 else
                                         " (does not match format)" if matches == 0 else ""))
        return {"id": fid, "flag": flag, "duplicate": duplicate,
                "matches_format": bool(matches) if matches is not None else None}

    def list_flags(self, challenge_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM flags WHERE challenge_id=? ORDER BY id", (int(challenge_id),)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["flag"] = self.vault.decrypt(d["flag"])
            d.pop("flag_hash", None)
            out.append(d)
        return out

    def find_flags_in_text(self, challenge_id: int, text: str) -> list[str]:
        """Find flags in any output using the challenge format or the generic pattern."""
        ch = self.require_challenge(challenge_id)
        pattern = ch["flag_format"] or r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}"
        found = []
        for m in re.finditer(pattern, text or ""):
            val = m.group(0)
            if val not in found:
                found.append(val)
        return found

    # ---------- loot ----------
    def add_loot(self, challenge_id: int | None, kind: str, value: str,
                 label: str = "", source: str = "") -> int:
        if challenge_id is not None:
            self.require_challenge(challenge_id)
        if kind not in LOOT_KINDS:
            kind = "other"
        value = (value or "").strip()
        if not value:
            raise ValueError("Loot value is empty")
        cur = self.conn.execute(
            "INSERT INTO loot(challenge_id,kind,label,value,source,created_at) VALUES(?,?,?,?,?,?)",
            (challenge_id, kind, label or "", self.vault.encrypt(value), source or "", _now()),
        )
        self.conn.commit()
        if challenge_id is not None:
            self.log_event(challenge_id, "loot_added", f"{kind}: {label or value[:60]}")
        return int(cur.lastrowid)

    def list_loot(self, challenge_id: int | None = None) -> list[dict]:
        if challenge_id is None:
            rows = self.conn.execute("SELECT * FROM loot ORDER BY id DESC").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM loot WHERE challenge_id=? ORDER BY id", (int(challenge_id),)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["value"] = self.vault.decrypt(d["value"])
            out.append(d)
        return out

    # ---------- meta / secrets / fingerprints (v0.2.0) ----------
    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        self.conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_secret(self, key: str, value: str) -> None:
        """Store a secret encrypted in the vault; never plain text."""
        self.set_meta("secret:" + key, self.vault.encrypt(value or ""))

    def get_secret(self, key: str) -> str:
        raw = self.get_meta("secret:" + key, "")
        return self.vault.decrypt(raw) if raw else ""

    def add_fingerprint(self, challenge_id: int, sha256: str, filename: str = "") -> None:
        self.require_challenge(challenge_id)
        self.conn.execute(
            "INSERT OR IGNORE INTO fingerprints(challenge_id,sha256,filename,created_at)"
            " VALUES(?,?,?,?)", (int(challenge_id), sha256.lower(), filename or "", _now()))
        self.conn.commit()

    def list_fingerprints(self, challenge_id: int | None = None) -> list[dict]:
        if challenge_id is None:
            rows = self.conn.execute("SELECT * FROM fingerprints ORDER BY id").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM fingerprints WHERE challenge_id=? ORDER BY id",
                (int(challenge_id),)).fetchall()
        return [dict(r) for r in rows]

    def find_challenge_by_external(self, source: str, external_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM challenges WHERE source=? AND external_id=?",
            (source, str(external_id))).fetchone()
        return dict(row) if row else None

    def stats(self) -> dict:
        q = lambda sql: self.conn.execute(sql).fetchone()[0]
        return {
            "challenges": q("SELECT COUNT(*) FROM challenges"),
            "solved": q("SELECT COUNT(*) FROM challenges WHERE status='solved'"),
            "points_solved": q("SELECT COALESCE(SUM(points),0) FROM challenges WHERE status='solved'"),
            "flags": q("SELECT COUNT(*) FROM flags"),
            "loot": q("SELECT COUNT(*) FROM loot"),
            "notes": q("SELECT COUNT(*) FROM notes"),
        }
