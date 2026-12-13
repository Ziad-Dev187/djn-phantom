"""Spaced-repetition flashcards (simplified SM-2).

Cards can be created manually, generated from challenge notes, or seeded
from a built-in deck of common CTF techniques. Scheduling follows the
SM-2 algorithm in simplified form: intervals of 1 day, then 6 days, then
the previous interval multiplied by the ease factor (floor 1.3). A grade
below 3 resets repetitions and counts as a lapse.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

INITIAL_EASE = 2.5
MIN_EASE = 1.3

# Built-in technique deck: formal question/answer pairs covering common
# CTF techniques. Each entry is a mapping with front, back and tags.
TECHNIQUES = [
    {"front": "What is the first enumeration step against an unknown host?",
     "back": "Run a staged port scan (for example nmap -sV -sC) and record "
             "every open service before attempting exploitation.",
     "tags": "enumeration,network"},
    {"front": "How is an IDOR vulnerability confirmed?",
     "back": "Change an object identifier in a request and verify that the "
             "server returns another user's object without authorisation.",
     "tags": "web,access-control"},
    {"front": "What indicates a server-side template injection?",
     "back": "An arithmetic expression such as {{7*7}} supplied as input is "
             "evaluated by the server and rendered as 49.",
     "tags": "web,ssti"},
    {"front": "Which checks apply to an uploaded file in a web challenge?",
     "back": "Extension and content-type filtering, stored location, "
             "execution of the uploaded file, and path traversal in the "
             "file name.",
     "tags": "web,upload"},
    {"front": "What weakness makes textbook RSA factorable in CTF tasks?",
     "back": "A small modulus, close primes, a shared prime between moduli, "
             "or a small private exponent.",
     "tags": "crypto,rsa"},
    {"front": "How is a reused XOR keystream detected?",
     "back": "XOR of two ciphertexts encrypted with the same keystream "
             "equals XOR of the two plaintexts, which leaks structure.",
     "tags": "crypto,xor"},
    {"front": "What is the first step in binary reverse engineering?",
     "back": "Run file and strings, inspect imports, then locate the "
             "comparison that accepts or rejects the input.",
     "tags": "reverse"},
    {"front": "Which binary protections must be recorded before exploitation?",
     "back": "PIE, NX, stack canary and RELRO, for example with checksec.",
     "tags": "pwn"},
    {"front": "How is the offset to the saved return address found?",
     "back": "Send a cyclic pattern, observe the overwritten value in the "
             "crash, and compute the pattern offset.",
     "tags": "pwn"},
    {"front": "What is the first step in file forensics?",
     "back": "Identify the true file type, then examine strings, metadata "
             "and embedded or appended data before deep carving.",
     "tags": "forensics"},
    {"front": "How are hidden files detected inside a carrier file?",
     "back": "Compare the declared structure with the actual size and use "
             "binwalk or manual offset inspection to find appended data.",
     "tags": "forensics,steganography"},
    {"front": "What does an SMB null session allow?",
     "back": "Unauthenticated enumeration of shares, users and policies on "
             "a misconfigured SMB service.",
     "tags": "network,smb"},
    {"front": "Which Kerberos attack requests service tickets for offline cracking?",
     "back": "Kerberoasting: request TGS tickets for service accounts and "
             "crack them offline.",
     "tags": "ad,kerberos"},
    {"front": "What is AS-REP roasting?",
     "back": "Requesting an AS-REP for an account with Kerberos "
             "pre-authentication disabled and cracking it offline.",
     "tags": "ad,kerberos"},
    {"front": "How is a JWT algorithm confusion attack performed?",
     "back": "Change the algorithm from RS256 to HS256 and sign the token "
             "with the server's public key as the HMAC secret.",
     "tags": "web,jwt"},
    {"front": "What is the purpose of a staged directory brute force?",
     "back": "Discover unlinked paths with a wordlist (for example ffuf) "
             "before testing the application logic in depth.",
     "tags": "web,enumeration"},
    {"front": "How are credentials in an APK usually located?",
     "back": "Decompile with jadx and search resources, strings and code "
             "for keys, tokens and hard-coded passwords.",
     "tags": "apk,android"},
    {"front": "What does an exported Android component imply?",
     "back": "Other applications can invoke the activity, service or "
             "receiver directly, which may bypass intended access checks.",
     "tags": "apk,android"},
]


def _coerce_now(now=None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    text = str(now).strip()
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def ensure_schema(store) -> None:
    store.conn.execute(
        """
        CREATE TABLE IF NOT EXISTS flashcards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            front TEXT NOT NULL,
            back TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            ease REAL NOT NULL DEFAULT 2.5,
            interval_days INTEGER NOT NULL DEFAULT 0,
            repetitions INTEGER NOT NULL DEFAULT 0,
            due_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_reviewed_at TEXT,
            lapses INTEGER NOT NULL DEFAULT 0
        )
        """)
    store.conn.commit()


def _row_to_card(row) -> dict:
    return dict(row)


def add_card(store, front: str, back: str, tags: str = "",
             source: str = "", now=None) -> dict:
    ensure_schema(store)
    front = (front or "").strip()
    back = (back or "").strip()
    if not front:
        raise ValueError("Card front is required.")
    if not back:
        raise ValueError("Card back is required.")
    moment = _coerce_now(now)
    cur = store.conn.execute(
        "INSERT INTO flashcards(front,back,tags,source,ease,interval_days,"
        "repetitions,due_at,created_at,last_reviewed_at,lapses) "
        "VALUES(?,?,?,?,?,0,0,?,?,NULL,0)",
        (front, back, tags or "", source or "", INITIAL_EASE,
         _iso(moment), _iso(moment)))
    store.conn.commit()
    return get_card(store, int(cur.lastrowid))


def get_card(store, card_id: int) -> dict:
    ensure_schema(store)
    row = store.conn.execute(
        "SELECT * FROM flashcards WHERE id=?", (int(card_id),)).fetchone()
    if row is None:
        raise ValueError(f"No flashcard with id {card_id}.")
    return _row_to_card(row)


def list_cards(store, tag: str = "", source: str = "",
               limit: int = 500) -> list[dict]:
    ensure_schema(store)
    rows = store.conn.execute(
        "SELECT * FROM flashcards ORDER BY due_at, id LIMIT ?",
        (max(1, min(int(limit or 500), 5000)),)).fetchall()
    cards = [_row_to_card(r) for r in rows]
    if tag:
        cards = [c for c in cards
                 if tag.lower() in [t.strip().lower()
                                    for t in c["tags"].split(",")]]
    if source:
        cards = [c for c in cards if c["source"] == source]
    return cards


def due_cards(store, now=None, limit: int = 100) -> list[dict]:
    ensure_schema(store)
    moment = _iso(_coerce_now(now))
    rows = store.conn.execute(
        "SELECT * FROM flashcards WHERE due_at<=? ORDER BY due_at, id "
        "LIMIT ?", (moment, max(1, min(int(limit or 100), 5000)))).fetchall()
    return [_row_to_card(r) for r in rows]


def review_card(store, card_id: int, grade: int, now=None) -> dict:
    """Grade a review 0-5 and reschedule the card (simplified SM-2)."""
    ensure_schema(store)
    if isinstance(grade, bool) or not isinstance(grade, int):
        raise ValueError("Grade must be an integer from 0 to 5.")
    if grade < 0 or grade > 5:
        raise ValueError("Grade must be an integer from 0 to 5.")
    card = get_card(store, card_id)
    moment = _coerce_now(now)
    ease = float(card["ease"])
    ease = max(MIN_EASE,
               ease + (0.1 - (5 - grade) * (0.08 + (5 - grade) * 0.02)))
    lapses = int(card["lapses"])
    if grade < 3:
        repetitions = 0
        interval = 1
        lapses += 1
    else:
        repetitions = int(card["repetitions"]) + 1
        if repetitions == 1:
            interval = 1
        elif repetitions == 2:
            interval = 6
        else:
            interval = max(1, round(int(card["interval_days"]) * ease))
    due_at = _iso(moment + timedelta(days=interval))
    store.conn.execute(
        "UPDATE flashcards SET ease=?, interval_days=?, repetitions=?, "
        "due_at=?, last_reviewed_at=?, lapses=? WHERE id=?",
        (round(ease, 4), interval, repetitions, due_at, _iso(moment),
         lapses, int(card_id)))
    store.conn.commit()
    return get_card(store, card_id)


def stats(store, now=None) -> dict:
    ensure_schema(store)
    moment = _iso(_coerce_now(now))
    row = store.conn.execute(
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(CASE WHEN due_at<=? THEN 1 ELSE 0 END),0) AS due, "
        "COALESCE(SUM(CASE WHEN last_reviewed_at IS NULL THEN 1 ELSE 0 END),0)"
        " AS new_cards, "
        "COALESCE(SUM(lapses),0) AS lapses, "
        "COALESCE(AVG(ease),0) AS average_ease, "
        "COALESCE(SUM(CASE WHEN interval_days>=21 THEN 1 ELSE 0 END),0)"
        " AS mature FROM flashcards", (moment,)).fetchone()
    return {
        "total": int(row["total"]),
        "due": int(row["due"]),
        "new": int(row["new_cards"]),
        "lapses": int(row["lapses"]),
        "average_ease": round(float(row["average_ease"]), 3),
        "mature": int(row["mature"]),
    }


def _existing_fronts(store, source: str) -> set:
    rows = store.conn.execute(
        "SELECT front, back FROM flashcards WHERE source=?",
        (source,)).fetchall()
    return {(r["front"], r["back"]) for r in rows}


def _cloze(line: str) -> tuple[str, str] | None:
    words = re.findall(r"[A-Za-z][A-Za-z0-9_-]{4,}", line)
    if not words:
        return None
    term = max(words, key=len)
    front = re.sub(r"\b" + re.escape(term) + r"\b", "[...]", line, count=1)
    if front == line:
        return None
    return (f"Complete the note: {front}", line)


def generate_from_notes(store, challenge_id: int) -> dict:
    """Create cards from a challenge's notes.

    Lines containing '->' or a 'term: definition' pattern become
    question/answer cards. Other substantive lines become cloze-style
    cards with the longest term blanked out. Re-running does not create
    duplicates for the same challenge.
    """
    ensure_schema(store)
    challenge = store.require_challenge(challenge_id)
    source = f"notes:{int(challenge_id)}"
    existing = _existing_fronts(store, source)
    created, skipped, card_ids = 0, 0, []
    for note in store.list_notes(challenge_id):
        for raw_line in (note["body"] or "").splitlines():
            line = raw_line.strip().lstrip("-*# ").strip()
            if len(line) < 8:
                continue
            pair = None
            if "->" in line:
                left, _, right = line.partition("->")
                if left.strip() and right.strip():
                    pair = (left.strip(), right.strip())
            if pair is None:
                match = re.match(r"^([^:]{2,80}):\s+(.+)$", line)
                if match and "://" not in match.group(1):
                    pair = (match.group(1).strip(), match.group(2).strip())
            if pair is None:
                pair = _cloze(line)
            if pair is None:
                skipped += 1
                continue
            front, back = pair
            if (front, back) in existing:
                skipped += 1
                continue
            card = add_card(store, front, back,
                            tags=challenge.get("category", "") or "",
                            source=source)
            existing.add((front, back))
            created += 1
            card_ids.append(card["id"])
    return {"created": created, "skipped": skipped, "card_ids": card_ids,
            "challenge_id": int(challenge_id)}


def generate_from_techniques(store) -> dict:
    """Seed the built-in technique deck. Idempotent."""
    ensure_schema(store)
    source = "techniques"
    existing = _existing_fronts(store, source)
    created, skipped, card_ids = 0, 0, []
    for entry in TECHNIQUES:
        if (entry["front"], entry["back"]) in existing:
            skipped += 1
            continue
        card = add_card(store, entry["front"], entry["back"],
                        tags=entry.get("tags", ""), source=source)
        created += 1
        card_ids.append(card["id"])
    return {"created": created, "skipped": skipped, "card_ids": card_ids}


def export_json(store) -> str:
    ensure_schema(store)
    cards = list_cards(store, limit=5000)
    payload = {"format": "djn-phantom-flashcards", "version": 1,
               "cards": [{k: c[k] for k in
                          ("front", "back", "tags", "source", "ease",
                           "interval_days", "repetitions", "due_at",
                           "created_at", "last_reviewed_at", "lapses")}
                         for c in cards]}
    return json.dumps(payload, indent=2, ensure_ascii=False)


def import_json(store, text) -> dict:
    ensure_schema(store)
    if isinstance(text, (list, dict)):
        payload = text
    else:
        try:
            payload = json.loads(text or "")
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Flashcard import is not valid JSON.") from exc
    entries = payload.get("cards") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise ValueError("Flashcard import must be a list or an object "
                         "with a 'cards' list.")
    created, skipped = 0, 0
    for entry in entries:
        if not isinstance(entry, dict):
            skipped += 1
            continue
        front = str(entry.get("front") or "").strip()
        back = str(entry.get("back") or "").strip()
        if not front or not back:
            skipped += 1
            continue
        card = add_card(store, front, back,
                        tags=str(entry.get("tags") or ""),
                        source=str(entry.get("source") or "import"))
        # Restore scheduling state when present and valid.
        try:
            ease = max(MIN_EASE, float(entry.get("ease", INITIAL_EASE)))
            interval = max(0, int(entry.get("interval_days", 0)))
            repetitions = max(0, int(entry.get("repetitions", 0)))
            lapses = max(0, int(entry.get("lapses", 0)))
            due_at = entry.get("due_at")
            due_iso = _iso(_coerce_now(due_at)) if due_at else card["due_at"]
            last = entry.get("last_reviewed_at")
            last_iso = _iso(_coerce_now(last)) if last else None
        except (TypeError, ValueError):
            skipped += 0  # card kept with default schedule
            created += 1
            continue
        store.conn.execute(
            "UPDATE flashcards SET ease=?, interval_days=?, repetitions=?, "
            "due_at=?, last_reviewed_at=?, lapses=? WHERE id=?",
            (ease, interval, repetitions, due_iso, last_iso, lapses,
             card["id"]))
        store.conn.commit()
        created += 1
    return {"created": created, "skipped": skipped}
