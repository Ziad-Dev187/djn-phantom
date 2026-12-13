"""Printable, self-contained HTML security reports.

``build_report`` renders the contents of a :class:`~djn_phantom.db.Store`
(all challenges, or one selected challenge) as a single HTML document
with inline CSS and an inline SVG severity chart. The document has no
external references and no scripts, so it can be printed, archived or
shared as one file.

Redaction is on by default: flag and loot values are masked, and every
rendered text field is scrubbed of any exact flag or loot value that
appears inside it (for example a credential copied into a note), in
addition to the generic secret patterns from the triage module. Meta
secrets are never read by this module.

Findings may be supplied by the caller as dictionaries with ``title``,
``severity`` and ``detail`` (or ``description``) keys, optionally with
``challenge_id``, ``evidence`` and ``recommendation``. Each finding is
mapped to MITRE ATT&CK techniques and CWE weaknesses through
:func:`djn_phantom.mapping.map_finding`. When no findings are supplied,
informational observations are derived from the stored challenges,
flags and loot so the report still summarises the engagement.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from .mapping import map_finding
from .triage import redact_secrets

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_SEVERITY_ALIASES = {
    "critical": "Critical", "crit": "Critical",
    "high": "High",
    "medium": "Medium", "med": "Medium", "moderate": "Medium",
    "low": "Low",
    "info": "Info", "informational": "Info", "information": "Info",
    "none": "Info", "observation": "Info",
}
_SEVERITY_COLORS = {
    "Critical": "#b91c1c", "High": "#ea580c", "Medium": "#d97706",
    "Low": "#2563eb", "Info": "#64748b",
}
_MAX_TEXT = 20000


def normalize_severity(value) -> str:
    """Normalise a severity label to one of :data:`SEVERITIES`."""
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), "Info")


def severity_counts(findings) -> dict:
    """Count findings per canonical severity (all five keys present)."""
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings or []:
        if isinstance(finding, dict):
            counts[normalize_severity(finding.get("severity"))] += 1
        else:
            counts["Info"] += 1
    return counts


def severity_svg(counts: dict) -> str:
    """Render severity counts as a self-contained inline SVG bar chart."""
    normalised = {severity: 0 for severity in SEVERITIES}
    for key, value in (counts or {}).items():
        try:
            amount = max(0, int(value))
        except (TypeError, ValueError):
            continue
        normalised[normalize_severity(key)] += amount
    maximum = max(normalised.values(), default=0)
    bar_area = 320
    row_height = 26
    height = row_height * len(SEVERITIES) + 8
    parts = [
        f'<svg viewBox="0 0 520 {height}" width="520" height="{height}" '
        f'role="img" aria-label="Findings by severity">',
        "<title>Findings by severity</title>",
    ]
    for index, severity in enumerate(SEVERITIES):
        count = normalised[severity]
        y = 4 + index * row_height
        width = int(bar_area * count / maximum) if maximum else 0
        parts.append(
            f'<text x="0" y="{y + 15}" font-size="13" '
            f'font-family="sans-serif" fill="#1f2937">{severity}</text>')
        parts.append(
            f'<rect x="90" y="{y + 3}" width="{bar_area}" height="16" '
            f'fill="#e5e7eb" rx="3"/>')
        if width:
            parts.append(
                f'<rect x="90" y="{y + 3}" width="{width}" height="16" '
                f'fill="{_SEVERITY_COLORS[severity]}" rx="3"/>')
        parts.append(
            f'<text x="{90 + bar_area + 10}" y="{y + 15}" font-size="13" '
            f'font-family="sans-serif" fill="#1f2937">{count}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


class _Scrubber:
    """Remove sensitive values from rendered text when redacting."""

    def __init__(self, sensitive_values, redact: bool):
        self.redact = redact
        self.values = sorted(
            {str(v) for v in sensitive_values if v and len(str(v)) >= 4},
            key=len, reverse=True) if redact else []

    def clean(self, value) -> str:
        text = str(value if value is not None else "")
        if not self.redact:
            return text[:_MAX_TEXT]
        for sensitive in self.values:
            if sensitive in text:
                text = text.replace(sensitive, "***redacted***")
        return redact_secrets(text)[:_MAX_TEXT]

    def esc(self, value) -> str:
        return _esc(self.clean(value))


def _mask_flag(flag: str, redact: bool) -> str:
    if not redact:
        return flag
    if "{" in flag:
        return flag.split("{", 1)[0] + "{***redacted***}"
    return "***redacted***"


def _mask_loot(value: str, redact: bool) -> str:
    if not redact:
        return value
    return f"•••••••• (masked, {len(value)} characters)"


def _normalise_finding(raw, index: int, challenge_names: dict) -> dict:
    if isinstance(raw, str):
        raw = {"title": raw}
    if not isinstance(raw, dict):
        raw = {"title": str(raw)}
    title = str(raw.get("title") or raw.get("name") or f"Finding {index}")
    detail = str(raw.get("detail") or raw.get("description") or "")
    mappings = raw.get("mapping") or map_finding(f"{title}\n{detail}")
    if isinstance(mappings, dict):
        mappings = [mappings]
    mitre = raw.get("mitre") or [t for entry in mappings
                                 for t in entry.get("mitre", [])]
    cwe = raw.get("cwe") or [w for entry in mappings
                             for w in entry.get("cwe", [])]
    # De-duplicate while preserving order.
    def dedupe(items):
        seen, out = set(), []
        for item in items:
            key = item.get("id") if isinstance(item, dict) else str(item)
            if key not in seen:
                seen.add(key)
                out.append(item)
        return out

    recommendation = str(raw.get("recommendation")
                         or raw.get("remediation") or "")
    if not recommendation and mappings:
        recommendation = str(mappings[0].get("remediation") or "")
    challenge_id = raw.get("challenge_id")
    return {
        "id": f"F-{index:02d}",
        "title": title,
        "severity": normalize_severity(raw.get("severity")),
        "detail": detail,
        "evidence": str(raw.get("evidence") or ""),
        "recommendation": recommendation,
        "challenge_id": challenge_id,
        "challenge_name": str(raw.get("challenge_name")
                              or challenge_names.get(challenge_id, "")),
        "mitre": dedupe(mitre),
        "cwe": dedupe(cwe),
    }


def _derived_findings(challenges: list[dict], flags_by_challenge: dict,
                      loot: list[dict]) -> list[dict]:
    """Informational observations derived from stored engagement data."""
    findings = []
    for challenge in challenges:
        cid = challenge.get("id")
        if challenge.get("status") == "solved":
            findings.append({
                "title": f"Challenge solved: {challenge.get('name', '')}",
                "severity": "info",
                "detail": f"Category {challenge.get('category', 'misc')}, "
                          f"{challenge.get('points', 0)} points"
                          + (f", solved at {challenge['solved_at']}"
                             if challenge.get("solved_at") else "") + ".",
                "challenge_id": cid,
            })
        flag_count = len(flags_by_challenge.get(cid, []))
        if flag_count:
            findings.append({
                "title": f"Flag material recorded for "
                         f"{challenge.get('name', '')}",
                "severity": "info",
                "detail": f"{flag_count} flag attempt(s) are stored in "
                          "the encrypted flag vault.",
                "challenge_id": cid,
            })
    credential_kinds = {"password", "hash", "key", "token"}
    credentials = [item for item in loot
                   if item.get("kind") in credential_kinds]
    if credentials:
        findings.append({
            "title": "Credential material collected during the engagement",
            "severity": "low",
            "detail": f"{len(credentials)} credential item(s) "
                      "(password, hash, key or token) are stored in the "
                      "encrypted loot vault. Values are masked in this "
                      "report; rotate any live credential that was "
                      "exposed (credential exposure).",
        })
    return findings


def _format_refs(items, scrubber: _Scrubber) -> str:
    if not items:
        return "—"
    rendered = []
    for item in items:
        if isinstance(item, dict):
            label = item.get("id", "")
            name = item.get("name", "")
            rendered.append(scrubber.esc(f"{label} {name}".strip()))
        else:
            rendered.append(scrubber.esc(item))
    return "<br>".join(rendered)


_CSS = """
:root { color-scheme: light; }
body { font-family: Georgia, 'Times New Roman', serif; color: #111827;
  margin: 2.5rem auto; max-width: 880px; padding: 0 1.25rem;
  line-height: 1.55; }
h1 { font-size: 1.9rem; margin-bottom: .25rem; }
h2 { font-size: 1.35rem; border-bottom: 2px solid #111827;
  padding-bottom: .3rem; margin-top: 2.2rem; }
h3 { font-size: 1.1rem; margin-top: 1.6rem; }
.meta { color: #4b5563; font-size: .95rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0;
  font-size: .92rem; }
th, td { border: 1px solid #d1d5db; padding: .45rem .6rem;
  text-align: left; vertical-align: top; }
th { background: #f3f4f6; font-family: sans-serif; font-size: .85rem; }
.badge { display: inline-block; padding: .1rem .55rem; border-radius: 999px;
  color: #fff; font-family: sans-serif; font-size: .8rem; font-weight: 600; }
code, .mono { font-family: ui-monospace, Menlo, Consolas, monospace;
  font-size: .88em; word-break: break-all; }
.summary-grid { display: flex; flex-wrap: wrap; gap: 1rem; margin: 1rem 0; }
.stat { border: 1px solid #d1d5db; border-radius: .5rem; padding: .7rem 1rem;
  min-width: 7.5rem; }
.stat .value { font-size: 1.5rem; font-weight: 700; display: block; }
.stat .label { color: #4b5563; font-size: .85rem; font-family: sans-serif; }
.finding { border: 1px solid #d1d5db; border-left: 5px solid #64748b;
  border-radius: .4rem; padding: .8rem 1rem; margin: 1rem 0; }
.note { white-space: pre-wrap; border-left: 3px solid #d1d5db;
  padding: .2rem .8rem; margin: .6rem 0; }
footer { margin-top: 3rem; color: #6b7280; font-size: .85rem;
  border-top: 1px solid #d1d5db; padding-top: .8rem; }
@page { margin: 2cm; }
@media print {
  body { margin: 0; max-width: none; }
  .finding, table, .stat { page-break-inside: avoid; }
  h2, h3 { page-break-after: avoid; }
  a { color: inherit; text-decoration: none; }
}
"""


def build_report(store, challenge_id=None, title: str = "Djn Phantom Security Report",
                 findings=None, redact: bool = True) -> str:
    """Build a printable, self-contained HTML report from a store.

    ``challenge_id`` restricts the report to one challenge; ``findings``
    supplies explicit findings (derived observations are used when it is
    ``None``); ``redact`` masks flag and loot values and scrubs them
    from every rendered field.
    """
    all_challenges = store.list_challenges()
    if challenge_id is not None:
        challenges = [c for c in all_challenges
                      if c.get("id") == int(challenge_id)]
        if not challenges:
            raise ValueError(f"No challenge with id {challenge_id}")
    else:
        challenges = all_challenges
    challenge_names = {c.get("id"): c.get("name", "") for c in all_challenges}

    notes_by_challenge: dict = {}
    timeline_by_challenge: dict = {}
    flags_by_challenge: dict = {}
    for challenge in challenges:
        cid = challenge.get("id")
        notes_by_challenge[cid] = store.list_notes(cid)
        timeline_by_challenge[cid] = store.list_timeline(cid)
        flags_by_challenge[cid] = store.list_flags(cid)
    if challenge_id is not None:
        loot = store.list_loot(int(challenge_id))
    else:
        loot = store.list_loot()
    loot_by_challenge: dict = {}
    unassigned_loot = []
    for item in loot:
        if item.get("challenge_id") in notes_by_challenge:
            loot_by_challenge.setdefault(item["challenge_id"], []).append(item)
        elif challenge_id is None:
            unassigned_loot.append(item)

    sensitive = [f.get("flag", "") for flags in flags_by_challenge.values()
                 for f in flags]
    sensitive += [item.get("value", "") for item in loot]
    scrubber = _Scrubber(sensitive, redact)

    raw_findings = findings if findings is not None else _derived_findings(
        challenges, flags_by_challenge, loot)
    normalised = [_normalise_finding(raw, index + 1, challenge_names)
                  for index, raw in enumerate(raw_findings)]
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    normalised.sort(key=lambda f: order[f["severity"]])
    for index, finding in enumerate(normalised):
        finding["id"] = f"F-{index + 1:02d}"
    counts = severity_counts(normalised)

    solved = [c for c in challenges if c.get("status") == "solved"]
    points = sum(int(c.get("points") or 0) for c in solved)
    note_count = sum(len(v) for v in notes_by_challenge.values())
    flag_count = sum(len(v) for v in flags_by_challenge.values())
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scope = (f"Challenge: {challenges[0].get('name', '')}"
             if challenge_id is not None
             else f"All challenges ({len(challenges)})")
    highest = next((s for s in SEVERITIES if counts[s]), None)

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{scrubber.esc(title)}</title>",
        f"<style>{_CSS}</style></head><body>",
        f"<h1>{scrubber.esc(title)}</h1>",
        f'<p class="meta">Generated {generated} · Scope: '
        f"{scrubber.esc(scope)} · "
        + ("Sensitive values redacted." if redact
           else "Sensitive values shown in full; handle with care.")
        + "</p>",
        "<h2>Executive Summary</h2>",
    ]
    if normalised:
        summary = (
            f"This report covers {len(challenges)} challenge(s), of which "
            f"{len(solved)} are solved ({points} points). It records "
            f"{len(normalised)} finding(s)"
            + (f", the most severe rated {highest}" if highest else "")
            + f", supported by {note_count} note(s), {flag_count} flag "
              f"record(s) and {len(loot)} loot item(s) in the evidence "
              "appendix.")
    else:
        summary = (
            f"This report covers {len(challenges)} challenge(s), of which "
            f"{len(solved)} are solved ({points} points). No findings "
            "were supplied or derived; the evidence appendix records "
            f"{note_count} note(s), {flag_count} flag record(s) and "
            f"{len(loot)} loot item(s).")
    parts.append(f"<p>{scrubber.esc(summary)}</p>")
    parts.append('<div class="summary-grid">')
    for label, value in (("Challenges", len(challenges)),
                         ("Solved", len(solved)),
                         ("Points (solved)", points),
                         ("Findings", len(normalised)),
                         ("Notes", note_count),
                         ("Loot items", len(loot))):
        parts.append(f'<div class="stat"><span class="value">{value}</span>'
                     f'<span class="label">{label}</span></div>')
    parts.append("</div>")
    parts.append(severity_svg(counts))

    parts.append("<h2>Findings</h2>")
    if normalised:
        parts.append("<table><thead><tr><th>ID</th><th>Finding</th>"
                     "<th>Severity</th><th>Challenge</th>"
                     "<th>MITRE ATT&amp;CK</th><th>CWE</th></tr></thead>"
                     "<tbody>")
        for finding in normalised:
            color = _SEVERITY_COLORS[finding["severity"]]
            parts.append(
                "<tr>"
                f"<td>{finding['id']}</td>"
                f"<td>{scrubber.esc(finding['title'])}</td>"
                f'<td><span class="badge" style="background:{color}">'
                f"{finding['severity']}</span></td>"
                f"<td>{scrubber.esc(finding['challenge_name'] or '—')}</td>"
                f"<td>{_format_refs(finding['mitre'], scrubber)}</td>"
                f"<td>{_format_refs(finding['cwe'], scrubber)}</td>"
                "</tr>")
        parts.append("</tbody></table>")

        parts.append("<h2>Finding Details</h2>")
        for finding in normalised:
            color = _SEVERITY_COLORS[finding["severity"]]
            parts.append(
                f'<div class="finding" style="border-left-color:{color}">'
                f"<h3>{finding['id']} · {scrubber.esc(finding['title'])} "
                f'<span class="badge" style="background:{color}">'
                f"{finding['severity']}</span></h3>")
            if finding["challenge_name"]:
                parts.append("<p><strong>Challenge:</strong> "
                             f"{scrubber.esc(finding['challenge_name'])}</p>")
            if finding["detail"]:
                parts.append(f"<p>{scrubber.esc(finding['detail'])}</p>")
            if finding["evidence"]:
                parts.append("<p><strong>Evidence:</strong> "
                             f'<span class="mono">'
                             f"{scrubber.esc(finding['evidence'])}</span></p>")
            if finding["mitre"]:
                parts.append("<p><strong>MITRE ATT&amp;CK:</strong> "
                             + _format_refs(finding["mitre"], scrubber)
                             + "</p>")
            if finding["cwe"]:
                parts.append("<p><strong>CWE:</strong> "
                             + _format_refs(finding["cwe"], scrubber) + "</p>")
            if finding["recommendation"]:
                parts.append("<p><strong>Recommendation:</strong> "
                             f"{scrubber.esc(finding['recommendation'])}</p>")
            parts.append("</div>")
    else:
        parts.append("<p>No findings recorded.</p>")

    parts.append("<h2>Evidence Appendix</h2>")
    if not challenges:
        parts.append("<p>No challenges recorded.</p>")
    for challenge in challenges:
        cid = challenge.get("id")
        parts.append(f"<h3>{scrubber.esc(challenge.get('name', ''))}</h3>")
        parts.append(
            "<table><tbody>"
            f"<tr><th>Category</th><td>{scrubber.esc(challenge.get('category', ''))}</td>"
            f"<th>Status</th><td>{scrubber.esc(challenge.get('status', ''))}</td></tr>"
            f"<tr><th>Points</th><td>{int(challenge.get('points') or 0)}</td>"
            f"<th>Target</th><td>{scrubber.esc(challenge.get('target', ''))}</td></tr>"
            f"<tr><th>Tags</th><td>{scrubber.esc(challenge.get('tags', ''))}</td>"
            f"<th>Created</th><td>{scrubber.esc(challenge.get('created_at', ''))}</td></tr>"
            "</tbody></table>")
        if challenge.get("description"):
            parts.append(f"<p>{scrubber.esc(challenge['description'])}</p>")

        notes = notes_by_challenge.get(cid, [])
        parts.append(f"<h4>Notes ({len(notes)})</h4>")
        if notes:
            for note in notes:
                parts.append(
                    f'<div class="note">{scrubber.esc(note.get("body", ""))}'
                    f'<div class="meta">{scrubber.esc(note.get("created_at", ""))}'
                    "</div></div>")
        else:
            parts.append("<p>None.</p>")

        timeline = timeline_by_challenge.get(cid, [])
        parts.append(f"<h4>Timeline ({len(timeline)})</h4>")
        if timeline:
            parts.append("<table><thead><tr><th>Time</th><th>Event</th>"
                         "<th>Detail</th></tr></thead><tbody>")
            for event in timeline:
                # Note and loot timeline details are truncated copies of
                # the original text and may hold a partial secret that
                # exact-value scrubbing cannot recognise; mask them.
                detail = event.get("detail", "")
                if redact and event.get("event") in ("note_added",
                                                     "loot_added"):
                    detail = "***redacted***"
                parts.append(
                    f"<tr><td>{scrubber.esc(event.get('created_at', ''))}</td>"
                    f"<td>{scrubber.esc(event.get('event', ''))}</td>"
                    f"<td>{scrubber.esc(detail)}</td></tr>")
            parts.append("</tbody></table>")
        else:
            parts.append("<p>None.</p>")

        flags = flags_by_challenge.get(cid, [])
        parts.append(f"<h4>Flags ({len(flags)})</h4>")
        if flags:
            parts.append("<table><thead><tr><th>Flag</th>"
                         "<th>Matches format</th><th>Submitted</th></tr>"
                         "</thead><tbody>")
            for flag in flags:
                matches = flag.get("matches_format")
                parts.append(
                    f'<tr><td class="mono">'
                    f"{scrubber.esc(_mask_flag(str(flag.get('flag', '')), redact))}</td>"
                    f"<td>{'yes' if matches == 1 else 'no' if matches == 0 else 'unknown'}</td>"
                    f"<td>{scrubber.esc(flag.get('submitted_at', ''))}</td></tr>")
            parts.append("</tbody></table>")
        else:
            parts.append("<p>None.</p>")

        items = loot_by_challenge.get(cid, [])
        parts.append(f"<h4>Loot ({len(items)})</h4>")
        parts.append(_loot_table(items, redact, scrubber))

    if unassigned_loot:
        parts.append(f"<h3>Unassigned loot ({len(unassigned_loot)})</h3>")
        parts.append(_loot_table(unassigned_loot, redact, scrubber))

    parts.append(
        "<footer>Generated locally by Djn Phantom. This document is "
        "self-contained and contains no external references. "
        + ("Flag and loot values are masked; the full values remain in "
           "the encrypted local vault." if redact else
           "This copy contains unmasked flag and loot values; store and "
           "share it accordingly.")
        + "</footer></body></html>")
    return "\n".join(parts)


def _loot_table(items: list[dict], redact: bool, scrubber: _Scrubber) -> str:
    if not items:
        return "<p>None.</p>"
    rows = ["<table><thead><tr><th>Kind</th><th>Label</th><th>Value</th>"
            "<th>Source</th></tr></thead><tbody>"]
    for item in items:
        rows.append(
            f"<tr><td>{scrubber.esc(item.get('kind', ''))}</td>"
            f"<td>{scrubber.esc(item.get('label', ''))}</td>"
            f'<td class="mono">'
            f"{scrubber.esc(_mask_loot(str(item.get('value', '')), redact))}</td>"
            f"<td>{scrubber.esc(item.get('source', ''))}</td></tr>")
    rows.append("</tbody></table>")
    return "".join(rows)
