"""Writeup generation from a challenge, its notes, timeline, flags and loot."""
from __future__ import annotations

from .db import STATUS_LABELS, Store
from .mapping import map_finding, mapping_markdown
from .triage import redact_secrets


def generate_writeup(store: Store, challenge_id: int, redact: bool = False,
                     include_flags: bool = True) -> str:
    ch = store.require_challenge(challenge_id)
    notes = store.list_notes(challenge_id)
    timeline = store.list_timeline(challenge_id)
    flags = store.list_flags(challenge_id)
    loot = store.list_loot(challenge_id)

    lines = [
        f"# {ch['name']}",
        "",
        f"- Category: {ch['category']}",
        f"- Points: {ch['points']}",
        f"- Status: {STATUS_LABELS.get(ch['status'], ch['status'])}",
    ]
    if ch["target"]:
        lines.append(f"- Target: `{ch['target']}`")
    if ch["flag_format"]:
        lines.append(f"- Flag format: `{ch['flag_format']}`")
    lines += ["", "## Approach", ""]
    if notes:
        for note in notes:
            lines.append(note["body"])
            lines.append("")
    else:
        lines += ["_No notes recorded._", ""]

    lines += ["## Timeline", ""]
    if timeline:
        for event in timeline:
            detail = f" - {event['detail']}" if event["detail"] else ""
            lines.append(f"- {event['created_at']} [{event['event']}]{detail}")
    else:
        lines.append("- No events recorded.")
    lines.append("")

    if loot:
        lines += ["## Loot", "", "| Kind | Label | Value | Source |", "|---|---|---|---|"]
        for item in loot:
            value = "***redacted***" if redact else item["value"]
            lines.append(f"| {item['kind']} | {item['label']} | `{value}` | {item['source']} |")
        lines.append("")

    lines += ["## Flag", ""]
    if flags and include_flags:
        for flag in flags:
            value = "***redacted***" if redact else flag["flag"]
            lines.append(f"- `{value}` (recorded {flag['submitted_at']})")
    elif flags:
        lines.append(f"- {len(flags)} flag attempt(s) recorded; values omitted.")
    else:
        lines.append("- No flag recorded yet.")
    # MITRE ATT&CK / CWE mapping derived from the category and notes.
    mapping_text = ch["category"] + " " + " ".join(n["body"] for n in notes)
    entries = map_finding(mapping_text)
    if entries:
        lines += ["", "## MITRE ATT&CK and CWE mapping", "",
                  mapping_markdown(entries), ""]

    lines += ["", "## Conclusion", "", "_Summarize the key vulnerability and the fix._", ""]
    text = "\n".join(lines)
    return redact_secrets(text) if redact else text
