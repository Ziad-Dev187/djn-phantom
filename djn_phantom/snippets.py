"""Personal snippet library with template variables.

Snippets are stored locally and rendered with {{variable}} substitution.
Execution is deliberately narrow: a snippet runs only when it is a single
command line whose tool is on the runner allowlist, only through the
runner safe gate, and only with explicit confirmation. Every other
snippet (including all Python and multi-line shell) is returned as
copy-ready text with a clear refusal to execute.
"""
from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, timezone

from . import runner

_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_SHELL_OPERATORS = ("|", ";", "&&", "||", ">", "<", "`", "$(", "\n")
_COMMAND_LANGUAGES = {"shell", "bash", "sh", "command", "terminal"}

SEED_SNIPPETS = [
    {"name": "nmap-service-scan", "language": "shell",
     "body": "nmap -sV -sC {{target}}",
     "tags": "nmap,enumeration",
     "description": "Staged service and default-script scan of one target."},
    {"name": "nmap-full-tcp", "language": "shell",
     "body": "nmap -p- --min-rate 1000 {{target}}",
     "tags": "nmap,enumeration",
     "description": "Full TCP port scan; run after the staged scan."},
    {"name": "ffuf-directories", "language": "shell",
     "body": "ffuf -u {{url}}/FUZZ -w {{wordlist}}",
     "tags": "web,ffuf,enumeration",
     "description": "Directory discovery against a base URL."},
    {"name": "strings-flag-grep", "language": "shell",
     "body": "strings {{file}} | grep -iE '[A-Za-z0-9_]+\\{[^}]+\\}'",
     "tags": "forensics,strings",
     "description": "Copy-ready pipeline; pipelines are never executed "
                    "by the safe gate."},
    {"name": "curl-headers", "language": "shell",
     "body": "curl -i {{url}}",
     "tags": "web,curl",
     "description": "Fetch response headers and body for inspection."},
    {"name": "checksec-binary", "language": "shell",
     "body": "checksec --file={{file}}",
     "tags": "pwn,reverse",
     "description": "Record binary protections before exploitation."},
    {"name": "exiftool-metadata", "language": "shell",
     "body": "exiftool {{file}}",
     "tags": "forensics,metadata",
     "description": "Inspect embedded file metadata."},
    {"name": "dig-records", "language": "shell",
     "body": "dig {{domain}} ANY",
     "tags": "dns,enumeration",
     "description": "Query DNS records for a domain."},
    {"name": "python-http-server", "language": "python",
     "body": "python3 -m http.server {{port}}",
     "tags": "transfer,http",
     "description": "Copy-only note: serve the current directory over "
                    "HTTP for file transfer. Python snippets are never "
                    "executed by the safe gate."},
    {"name": "hashcat-note", "language": "shell",
     "body": "hashcat -m {{mode}} {{hashfile}} {{wordlist}}",
     "tags": "cracking,hashcat",
     "description": "Offline hash cracking with an explicit mode, hash "
                    "file and wordlist."},
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_schema(store) -> None:
    store.conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snippets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            language TEXT NOT NULL DEFAULT 'shell',
            body TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """)
    store.conn.commit()


def add_snippet(store, name: str, body: str, language: str = "shell",
                tags: str = "", description: str = "") -> dict:
    ensure_schema(store)
    name = (name or "").strip()
    body = (body or "").strip()
    if not name:
        raise ValueError("Snippet name is required.")
    if not body:
        raise ValueError("Snippet body is required.")
    if get_snippet(store, name) is not None:
        raise ValueError(f"A snippet named '{name}' already exists.")
    now = _now()
    cur = store.conn.execute(
        "INSERT INTO snippets(name,language,body,tags,description,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (name, (language or "shell").strip().lower(), body, tags or "",
         description or "", now, now))
    store.conn.commit()
    return get_snippet(store, int(cur.lastrowid))


def get_snippet(store, name_or_id) -> dict | None:
    ensure_schema(store)
    if isinstance(name_or_id, int) or str(name_or_id).isdigit():
        row = store.conn.execute(
            "SELECT * FROM snippets WHERE id=?",
            (int(name_or_id),)).fetchone()
        if row is not None:
            return dict(row)
    row = store.conn.execute(
        "SELECT * FROM snippets WHERE name=?", (str(name_or_id),)).fetchone()
    return dict(row) if row else None


def require_snippet(store, name_or_id) -> dict:
    snippet = get_snippet(store, name_or_id)
    if snippet is None:
        raise ValueError(f"No snippet named '{name_or_id}'.")
    return snippet


def list_snippets(store, language: str = "", tag: str = "") -> list[dict]:
    ensure_schema(store)
    rows = store.conn.execute(
        "SELECT * FROM snippets ORDER BY name").fetchall()
    snippets = [dict(r) for r in rows]
    if language:
        snippets = [s for s in snippets
                    if s["language"] == language.strip().lower()]
    if tag:
        snippets = [s for s in snippets
                    if tag.lower() in [t.strip().lower()
                                       for t in s["tags"].split(",")]]
    return snippets


def search_snippets(store, query: str) -> list[dict]:
    ensure_schema(store)
    needle = (query or "").strip().lower()
    if not needle:
        return list_snippets(store)
    return [s for s in list_snippets(store)
            if needle in s["name"].lower()
            or needle in s["body"].lower()
            or needle in s["tags"].lower()
            or needle in s["description"].lower()]


def delete_snippet(store, name_or_id) -> bool:
    ensure_schema(store)
    snippet = get_snippet(store, name_or_id)
    if snippet is None:
        return False
    cur = store.conn.execute(
        "DELETE FROM snippets WHERE id=?", (snippet["id"],))
    store.conn.commit()
    return cur.rowcount > 0


def render_snippet(snippet, variables: dict | None = None) -> dict:
    """Substitute {{variable}} placeholders.

    Accepts a snippet mapping or a raw body string. Missing variables are
    reported and left in place so the result is never silently wrong.
    """
    body = snippet["body"] if isinstance(snippet, dict) else str(snippet)
    variables = variables or {}
    missing: list[str] = []
    used: list[str] = []

    def replace(match):
        key = match.group(1)
        if key in variables:
            if key not in used:
                used.append(key)
            return str(variables[key])
        if key not in missing:
            missing.append(key)
        return match.group(0)

    text = _VARIABLE.sub(replace, body)
    return {"text": text, "missing": missing, "variables_used": used,
            "complete": not missing}


def export_json(store) -> str:
    payload = {"format": "djn-phantom-snippets", "version": 1,
               "snippets": [{k: s[k] for k in
                             ("name", "language", "body", "tags",
                              "description")}
                            for s in list_snippets(store)]}
    return json.dumps(payload, indent=2, ensure_ascii=False)


def import_json(store, text, overwrite: bool = False) -> dict:
    ensure_schema(store)
    if isinstance(text, (list, dict)):
        payload = text
    else:
        try:
            payload = json.loads(text or "")
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Snippet import is not valid JSON.") from exc
    entries = payload.get("snippets") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise ValueError("Snippet import must be a list or an object with "
                         "a 'snippets' list.")
    created, updated, skipped = 0, 0, 0
    for entry in entries:
        if not isinstance(entry, dict):
            skipped += 1
            continue
        name = str(entry.get("name") or "").strip()
        body = str(entry.get("body") or "").strip()
        if not name or not body:
            skipped += 1
            continue
        existing = get_snippet(store, name)
        if existing is not None and not overwrite:
            skipped += 1
            continue
        if existing is not None:
            store.conn.execute(
                "UPDATE snippets SET language=?, body=?, tags=?, "
                "description=?, updated_at=? WHERE id=?",
                (str(entry.get("language") or "shell").strip().lower(), body,
                 str(entry.get("tags") or ""),
                 str(entry.get("description") or ""), _now(),
                 existing["id"]))
            store.conn.commit()
            updated += 1
        else:
            add_snippet(store, name, body,
                        language=str(entry.get("language") or "shell"),
                        tags=str(entry.get("tags") or ""),
                        description=str(entry.get("description") or ""))
            created += 1
    return {"created": created, "updated": updated, "skipped": skipped}


def _refusal(snippet: dict, rendered: dict, reason: str,
             argv: list[str] | None = None) -> dict:
    return {"executed": False, "name": snippet["name"],
            "language": snippet["language"], "text": rendered["text"],
            "missing": rendered["missing"], "argv": argv,
            "reason": reason, "copy_ready": True}


def run_snippet(store, name, variables: dict | None = None,
                confirm: bool = False, runner_fn=None) -> dict:
    """Run a snippet only through the runner allowlist gate.

    A snippet is executable only when its language is a command language
    (or the allowlisted tool name itself), its rendered body is a single
    line without shell operators, and its tool is on the runner
    allowlist. All other snippets are returned as copy-ready text with a
    clear refusal. runner_fn(argv) may be injected for tests.
    """
    snippet = require_snippet(store, name)
    rendered = render_snippet(snippet, variables)
    if rendered["missing"]:
        return _refusal(
            snippet, rendered,
            "Missing variable(s): " + ", ".join(rendered["missing"])
            + ". Provide every variable before execution.")
    language = (snippet["language"] or "").strip().lower()
    if language not in _COMMAND_LANGUAGES \
            and language not in runner.ALLOWLIST:
        return _refusal(
            snippet, rendered,
            f"Snippets in language '{language}' are copy-only and are "
            "never executed. Copy the rendered text and run it manually "
            "if appropriate.")
    text = rendered["text"].strip()
    if any(operator in text for operator in _SHELL_OPERATORS):
        return _refusal(
            snippet, rendered,
            "The rendered snippet contains shell operators or multiple "
            "lines. Pipelines and compound commands are copy-only; the "
            "safe gate executes single allowlisted commands only.")
    try:
        argv = runner.parse_command(text)
    except ValueError as exc:
        return _refusal(snippet, rendered, str(exc))
    tool = argv[0].rsplit("/", 1)[-1]
    if language in runner.ALLOWLIST and tool != language:
        return _refusal(
            snippet, rendered,
            f"Snippet language is '{language}' but the command runs "
            f"'{tool}'. Refusing to execute a mismatched command.")
    if tool not in runner.ALLOWLIST:
        return _refusal(
            snippet, rendered,
            f"Tool '{tool}' is not on the runner allowlist. The snippet "
            "is returned as copy-ready text only.")
    try:
        argv = runner.validate_argv(argv)
    except ValueError as exc:
        return _refusal(snippet, rendered, str(exc), argv=argv)
    if not confirm:
        result = _refusal(
            snippet, rendered,
            "Execution requires explicit confirmation.", argv=argv)
        result["requires_confirmation"] = True
        return result
    try:
        if runner_fn is not None:
            outcome = runner_fn(argv)
        else:
            outcome = runner.run_allowlisted(argv, confirm=True)
    except ValueError as exc:
        return _refusal(snippet, rendered, str(exc), argv=argv)
    return {"executed": True, "name": snippet["name"],
            "language": language, "text": rendered["text"],
            "missing": [], "argv": argv, "copy_ready": False,
            "result": outcome}


def seed_snippets(store) -> dict:
    """Insert the built-in seed snippets. Idempotent."""
    ensure_schema(store)
    created, skipped = 0, 0
    for entry in SEED_SNIPPETS:
        if get_snippet(store, entry["name"]) is not None:
            skipped += 1
            continue
        add_snippet(store, entry["name"], entry["body"],
                    language=entry["language"], tags=entry["tags"],
                    description=entry["description"])
        created += 1
    return {"created": created, "skipped": skipped}
