"""Training mode: built-in graded challenges, XP, badges and a skill tree.

Flags are verified by SHA-256 hash only; no training flag is stored in
plain text in the source. Progress persists in the local database.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import date

# key, title, category, level, xp, prompt, flag sha256, hint
_CHALLENGES = [
    ("enc-1", "First Layer", "encoding", 1, 50,
     "Decode this Base64 text: cGhhbnRvbXtmaXJzdF9sYXllcl9kZWNvZGVkfQ==",
     "cc05946047579aea653ccbb75629cafc68a3c5b82e09e3fe7d2af690fbe9a7f8",
     "Use the Crypto Lab chained decoder."),
    ("enc-2", "Backwards Hex", "encoding", 2, 80,
     "This hex string was reversed before encoding. Reverse it, then decode "
     "the hex: d756372756675627f546e616f5875686b7d6f647e6168607",
     "debc739bbdf3fb596062fe3a51f033a81c69d30bbe92322dc9c2c34197878b7f",
     "A solver recipe with reverse, then hex decode, solves this."),
    ("enc-3", "Not Encryption", "encoding", 1, 50,
     "Apply ROT13: cunagbz{ebg13_vf_abg_rapelcgvba}",
     "100af959d8eac6703f0ff9ca197eb7432545441f90fa86b2c2e535a9dd2f517f",
     "ROT13 is its own inverse."),
    ("crypto-1", "Caesar's Shift", "crypto", 2, 80,
     "Every letter was shifted forward by 7: wohuavt{jhlzhy_zopmalk_zlclu}",
     "66ab66fbc08c455be1fdccc818dfdfe0e2480b8f4b5816219f0a3a62c57631db",
     "Shift each letter back by 7."),
    ("crypto-2", "Single Byte", "crypto", 3, 120,
     "Hex data XORed with one byte: 322a232c362d2f393a2d301d312b2c252e271d203b36273f",
     "5521c1d2e86fec88442383d73eb0893884e83f874e56aa176c7bea1a43754ad7",
     "The Crypto Lab XOR brute force ranks readable results first."),
    ("crypto-3", "Small Factors", "crypto", 4, 160,
     "Factor n=3233 with the RSA assistant. The flag words are small, rsa "
     "and factors, joined by underscores inside phantom{...}.",
     "4c853ade576b1c412af46d04d3d5826003ec7788a9b552a30d8ea5f27da5d213",
     "3233 factors into two small primes."),
    ("web-1", "Polite Robots", "web", 1, 50,
     "A site's robots.txt disallows /admin-backup-2024/. The lesson: "
     "robots.txt is a map, not a lock. The flag format is phantom{...} "
     "with words robots, tell and stories joined by underscores.",
     "37ff8a10d7499f762b0b731ac111f80828800a676a87093d2b553d1c210190dd",
     "Always read robots.txt and sitemap.xml first."),
    ("web-2", "Object Reference", "web", 2, 80,
     "Changing /invoice?id=1001 to id=1002 shows another customer's invoice. "
     "Name the vulnerability class in the flag: phantom{idor_..._...} "
     "using the words object and reference.",
     "62f5c17bea21d860afae4831970630f1295fb891029fe7cd77c86f4298408a68",
     "IDOR: insecure direct object reference."),
    ("for-1", "Strings in the Walls", "forensics", 1, 50,
     "A binary contains readable text. The flag words are strings, in, the "
     "and walls, joined by underscores inside phantom{...}.",
     "d55e828b6b02d0251799310fe9b10a9414c0dcf2f666ed4d107466d2522ecfbd",
     "File Triage extracts interesting strings automatically."),
    ("for-2", "Metadata Remembers", "forensics", 2, 80,
     "A photo's EXIF data still holds GPS coordinates. The flag words are "
     "metadata and remembers inside phantom{...}.",
     "95b973ac92323c0bf9b3dd2d9d25cd5bd971e34f23440de0288d80511e221788",
     "The OSINT module extracts EXIF GPS coordinates."),
    ("logic-1", "Sequence", "logic", 2, 80,
     "Next in sequence: 2, 6, 12, 20, 30, ?. The flag is "
     "phantom{sequence_...} with the word master.",
     "2794a8e4d1755d6d64da79f50ad8a8e77956b43a42d7dfac56e2b08aed98d9e4",
     "Differences grow by 2 each step; the answer is 42."),
    ("logic-2", "Halving the Search", "logic", 3, 120,
     "Guessing a number from 1 to 1,000,000 with higher/lower answers "
     "takes at most 20 guesses. The flag words are binary, search and "
     "wins inside phantom{...}.",
     "ee5c1a38e3d8939f006c9e4e510aa087410b7dc38bf3f180fa8ad61b49acc1e4",
     "log2(1,000,000) is below 20."),
]

BADGES = [
    (50, "First Steps"), (200, "Layer Peeler"), (400, "Code Breaker"),
    (700, "Field Analyst"), (1000, "Phantom Operator"),
]

SKILL_TREE = [
    {"key": "encoding", "title": "Encoding", "requires": []},
    {"key": "crypto", "title": "Cryptography", "requires": ["encoding"]},
    {"key": "web", "title": "Web Exploitation", "requires": ["encoding"]},
    {"key": "forensics", "title": "Forensics", "requires": ["encoding"]},
    {"key": "logic", "title": "Logic and Algorithms", "requires": []},
]


def list_challenges(store=None) -> list[dict]:
    solved = set()
    if store is not None:
        solved = {r[0] for r in store.conn.execute(
            "SELECT challenge_key FROM training_progress")}
    return [{"key": k, "title": t, "category": c, "level": lv, "xp": xp,
             "prompt": p, "hint": h, "solved": k in solved}
            for k, t, c, lv, xp, p, _digest, h in _CHALLENGES]


def daily_challenge(day: date | None = None) -> dict:
    day = day or date.today()
    index = int(hashlib.sha256(day.isoformat().encode()).hexdigest(), 16) \
        % len(_CHALLENGES)
    entry = _CHALLENGES[index]
    return {"date": day.isoformat(), "key": entry[0], "title": entry[1],
            "category": entry[2], "level": entry[3], "xp": entry[4],
            "prompt": entry[5]}


def submit(store, key: str, flag: str) -> dict:
    entry = next((c for c in _CHALLENGES if c[0] == key), None)
    if entry is None:
        raise ValueError(f"Unknown training challenge: {key}")
    digest = hashlib.sha256((flag or "").strip().encode()).hexdigest()
    correct = hmac.compare_digest(digest, entry[6])
    row = store.conn.execute(
        "SELECT xp, attempts FROM training_progress WHERE challenge_key=?",
        (key,)).fetchone()
    if correct and row is None:
        from datetime import datetime, timezone
        store.conn.execute(
            "INSERT INTO training_progress(challenge_key,solved_at,xp,attempts)"
            " VALUES(?,?,?,1)",
            (key, datetime.now(timezone.utc).isoformat(timespec="seconds"),
             entry[4]))
        store.conn.commit()
        return {"correct": True, "xp_awarded": entry[4],
                "already_solved": False, "progress": progress(store)}
    if row is not None:
        store.conn.execute(
            "UPDATE training_progress SET attempts=attempts+1 "
            "WHERE challenge_key=?", (key,))
        store.conn.commit()
    return {"correct": correct, "xp_awarded": 0,
            "already_solved": row is not None, "progress": progress(store)}


def progress(store) -> dict:
    rows = store.conn.execute(
        "SELECT challenge_key, xp FROM training_progress").fetchall()
    solved_keys = {r[0] for r in rows}
    total_xp = sum(r[1] for r in rows)
    by_category: dict[str, int] = {}
    for entry in _CHALLENGES:
        if entry[0] in solved_keys:
            by_category[entry[2]] = by_category.get(entry[2], 0) + 1
    tree = []
    for node in SKILL_TREE:
        unlocked = all(by_category.get(req, 0) >= 1
                       for req in node["requires"])
        tree.append({**node, "solved_in_category": by_category.get(node["key"], 0),
                     "unlocked": unlocked})
    return {
        "solved": len(solved_keys), "total": len(_CHALLENGES),
        "xp": total_xp,
        "badges": [name for threshold, name in BADGES if total_xp >= threshold],
        "next_badge": next(({"xp": t, "name": n} for t, n in BADGES
                            if total_xp < t), None),
        "skill_tree": tree,
        "daily": daily_challenge(),
    }
