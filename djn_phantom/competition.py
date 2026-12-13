"""Competition mode: end-time countdown and challenge prioritisation."""
from __future__ import annotations

from datetime import datetime, timezone

_STATUS_WEIGHT = {"in_progress": 30, "stuck": 10, "not_started": 20, "solved": -1000}


def set_competition(store, name: str, ends_at: str) -> dict:
    ends = _parse(ends_at)
    store.set_meta("competition_name", (name or "").strip())
    store.set_meta("competition_ends_at", ends.isoformat())
    return summary(store)


def _parse(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("End time must be ISO 8601, for example 2026-12-14T20:00:00+02:00") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def priority_score(challenge: dict, now: datetime) -> float:
    """Higher is more urgent: points, status momentum, and age since creation."""
    score = float(challenge.get("points") or 0)
    score += _STATUS_WEIGHT.get(challenge.get("status", ""), 0)
    created = challenge.get("created_at") or ""
    try:
        age_hours = max(0.0, (now - _parse(created)).total_seconds() / 3600)
    except ValueError:
        age_hours = 0.0
    if challenge.get("status") != "solved":
        score += min(age_hours, 72) * 0.1
    if challenge.get("flag_count"):
        score += 5  # an attempt exists: the challenge is warm
    return round(score, 2)


def summary(store, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    ends_raw = store.get_meta("competition_ends_at", "")
    remaining = None
    if ends_raw:
        remaining = int((_parse(ends_raw) - now).total_seconds())
    challenges = store.list_challenges()
    ranked = sorted(
        ({**c, "priority": priority_score(c, now)} for c in challenges),
        key=lambda c: c["priority"], reverse=True)
    open_challenges = [c for c in ranked if c["status"] != "solved"]
    return {
        "name": store.get_meta("competition_name", ""),
        "ends_at": ends_raw,
        "seconds_remaining": remaining,
        "ended": remaining is not None and remaining <= 0,
        "stats": store.stats(),
        "points_available": sum(c["points"] for c in open_challenges),
        "priority_queue": [
            {"id": c["id"], "name": c["name"], "category": c["category"],
             "points": c["points"], "status": c["status"], "priority": c["priority"]}
            for c in open_challenges[:20]],
    }
