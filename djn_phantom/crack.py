"""Hash cracking manager: persistent job queue for john/hashcat.

Jobs are stored in SQLite with status pending/running/done/failed.
Execution goes through the safe runner gate (allowlist + confirmation).
The hash value itself is encrypted at rest in the vault.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import runner as runner_mod

STATUSES = ("pending", "running", "done", "failed")
DEFAULT_WORDLIST = "/usr/share/wordlists/rockyou.txt"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def detect_crackers() -> dict:
    return {
        "john": {"installed": bool(shutil.which("john")),
                 "path": shutil.which("john"),
                 "install_command": "sudo apt install -y john"},
        "hashcat": {"installed": bool(shutil.which("hashcat")),
                    "path": shutil.which("hashcat"),
                    "install_command": "sudo apt install -y hashcat"},
        "wordlists": [p for p in (DEFAULT_WORDLIST,
                                  "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt")
                      if os.path.exists(p)],
    }


def build_command(tool: str, hash_file: str, wordlist: str,
                  hash_format: str = "") -> list[str]:
    if tool == "john":
        argv = ["john", f"--wordlist={wordlist}"]
        if hash_format:
            argv.append(f"--format={hash_format}")
        argv.append(hash_file)
        return argv
    if tool == "hashcat":
        argv = ["hashcat"]
        if hash_format:
            argv += ["-m", str(hash_format)]
        argv += [hash_file, wordlist, "--potfile-disable", "--quiet"]
        return argv
    raise ValueError("Tool must be 'john' or 'hashcat'.")


def create_job(store, hash_value: str, tool: str = "john", hash_format: str = "",
               wordlist: str = DEFAULT_WORDLIST,
               challenge_id: int | None = None) -> int:
    if tool not in ("john", "hashcat"):
        raise ValueError("Tool must be 'john' or 'hashcat'.")
    if not (hash_value or "").strip():
        raise ValueError("Hash value is empty.")
    if challenge_id is not None:
        store.require_challenge(challenge_id)
    preview = build_command(tool, "<hash-file>", wordlist, hash_format)
    cur = store.conn.execute(
        "INSERT INTO crack_jobs(challenge_id,tool,hash_value,hash_format,wordlist,"
        "command,status,created_at,updated_at) VALUES(?,?,?,?,?,?, 'pending',?,?)",
        (challenge_id, tool, store.vault.encrypt(hash_value.strip()), hash_format,
         wordlist, json.dumps(preview), _now(), _now()))
    store.conn.commit()
    return int(cur.lastrowid)


def _row(store, row) -> dict:
    d = dict(row)
    d["hash_value"] = store.vault.decrypt(d["hash_value"])
    d["command"] = json.loads(d["command"] or "[]")
    d["cracked"] = store.vault.decrypt(d["cracked"]) if d["cracked"] else ""
    return d


def list_jobs(store) -> list[dict]:
    rows = store.conn.execute("SELECT * FROM crack_jobs ORDER BY id DESC").fetchall()
    return [_row(store, r) for r in rows]


def get_job(store, job_id: int) -> dict:
    row = store.conn.execute("SELECT * FROM crack_jobs WHERE id=?",
                             (int(job_id),)).fetchone()
    if not row:
        raise ValueError(f"No crack job with id {job_id}")
    return _row(store, row)


def _set_status(store, job_id: int, status: str, output: str = "",
                cracked: str = "") -> None:
    store.conn.execute(
        "UPDATE crack_jobs SET status=?, output=?, cracked=?, updated_at=? WHERE id=?",
        (status, output[:20000],
         store.vault.encrypt(cracked) if cracked else "", _now(), int(job_id)))
    store.conn.commit()


def parse_cracked(output: str, hash_value: str) -> str:
    """Extract the plain text from john/hashcat style 'hash:plain' lines."""
    for line in (output or "").splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        left, _, right = line.partition(":")
        if left.strip().lower() == hash_value.strip().lower() and right.strip():
            return right.strip()
        # john --show style may include user:hash:plain:...
        parts = line.split(":")
        if len(parts) >= 3 and parts[1].strip().lower() == hash_value.strip().lower():
            return parts[2].strip()
    return ""


def run_job(store, job_id: int, confirm: bool = False, timeout: int = 300,
            runner=None) -> dict:
    """Run a queued job through the safe gate. `runner` is injectable for tests."""
    if not confirm:
        raise ValueError("Execution requires explicit confirmation.")
    job = get_job(store, job_id)
    run = runner or runner_mod.run_allowlisted
    _set_status(store, job_id, "running")
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="phantom-hash-", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(job["hash_value"] + "\n")
        os.chmod(tmp_path, 0o600)
        argv = build_command(job["tool"], tmp_path, job["wordlist"],
                             job["hash_format"])
        result = run(argv, confirm=True, timeout=timeout)
        output = result.get("output", "")
        cracked = parse_cracked(output, job["hash_value"])
        # john reports cracked passwords via --show; hashcat prints hash:plain.
        status = "done"
        _set_status(store, job_id, status, output=output, cracked=cracked)
        if cracked and job.get("challenge_id"):
            store.add_loot(job["challenge_id"], "password", cracked,
                           label=f"Cracked {job['tool']} hash", source="crack-manager")
        return {**get_job(store, job_id), "returncode": result.get("returncode")}
    except Exception as exc:
        _set_status(store, job_id, "failed", output=str(exc))
        return {**get_job(store, job_id), "error": str(exc)}
    finally:
        if tmp_path and Path(tmp_path).exists():
            Path(tmp_path).unlink()
