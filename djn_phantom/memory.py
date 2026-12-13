"""Seen-this-before memory: similarity search across past challenges."""
from __future__ import annotations

import re
from collections import Counter

_STOP = {"the", "and", "for", "with", "from", "this", "that", "was", "are",
         "not", "but", "have", "has", "into", "via", "use", "used", "using"}


def _tokens(text: str) -> Counter:
    return Counter(w for w in re.findall(r"[a-z0-9][a-z0-9_\-]{2,}", (text or "").lower())
                   if w not in _STOP)


def _challenge_text(store, challenge: dict) -> str:
    notes = " ".join(n["body"] for n in store.list_notes(challenge["id"]))
    return " ".join([challenge.get("name", ""), challenge.get("category", ""),
                     challenge.get("tags", ""), challenge.get("description", ""),
                     notes])


def similar(store, challenge_id: int | None = None, query: str = "",
            sha256: str = "", limit: int = 10) -> list[dict]:
    """Rank past challenges by category, tags, note keywords and fingerprints."""
    base = None
    base_tokens = _tokens(query)
    base_category = ""
    base_tags: set[str] = set()
    if challenge_id is not None:
        base = store.require_challenge(challenge_id)
        base_tokens += _tokens(_challenge_text(store, base))
        base_category = base.get("category", "")
        base_tags = {t.strip().lower() for t in (base.get("tags") or "").split(",") if t.strip()}
        if not sha256:
            fps = store.list_fingerprints(challenge_id)
            sha256 = fps[0]["sha256"] if fps else ""
    fingerprint_owners = {}
    if sha256:
        for fp in store.list_fingerprints():
            if fp["sha256"].lower() == sha256.lower():
                fingerprint_owners[fp["challenge_id"]] = fp
    results = []
    for challenge in store.list_challenges():
        if base and challenge["id"] == base["id"]:
            continue
        reasons = []
        score = 0.0
        if challenge["id"] in fingerprint_owners:
            score += 100
            reasons.append("identical file fingerprint")
        if base_category and challenge.get("category") == base_category:
            score += 10
            reasons.append(f"same category ({base_category})")
        tags = {t.strip().lower() for t in (challenge.get("tags") or "").split(",") if t.strip()}
        shared_tags = base_tags & tags
        if shared_tags:
            score += 15 * len(shared_tags)
            reasons.append("shared tags: " + ", ".join(sorted(shared_tags)))
        tokens = _tokens(_challenge_text(store, challenge))
        shared = [w for w in base_tokens if w in tokens]
        if shared:
            score += sum(min(base_tokens[w], tokens[w]) for w in shared)
            reasons.append("shared keywords: " + ", ".join(sorted(shared)[:8]))
        if score > 0:
            results.append({
                "id": challenge["id"], "name": challenge["name"],
                "category": challenge["category"], "status": challenge["status"],
                "score": round(score, 2), "reasons": reasons,
                "writeup_url": f"/api/challenges/{challenge['id']}/writeup",
            })
    results.sort(key=lambda r: r["score"], reverse=True)
    return results[:max(1, int(limit))]
