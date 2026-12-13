"""Parallel specialist AI agents with a critic.

Five specialists (web, Active Directory, forensics, crypto, APK) review a
challenge context in parallel through the user's own OpenAI-compatible
provider (key stored encrypted, shared with the hint ladder). A critic
then classifies every finding as confirmed, lead or false-positive with
a stated reason. Without a configured key, a rule-based offline panel
answers instead. Agents propose; they never execute commands. Every
proposed action requires explicit operator approval through the safe
execution gate, and challenge context is used only with consent.
"""
from __future__ import annotations

import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import hints as hints_mod

SPECIALISTS = {
    "web": {
        "title": "Web specialist",
        "focus": "Web application vulnerabilities: injection, XSS, SSTI, "
                 "XXE, SSRF, file inclusion and upload, IDOR/BOLA, JWT and "
                 "session handling, API authorisation and business logic.",
        "signals": [
            ("jwt", "JWT present in the evidence",
             "Verify the signature algorithm, test alg=none and weak HMAC "
             "secrets, and inspect role claims."),
            ("sql", "SQL injection indicator",
             "Confirm with boolean and time-based probes, then extract "
             "with a conservative rate."),
            ("upload", "File upload surface",
             "Test extension, MIME and polyglot bypasses and whether the "
             "stored file is reachable and executable."),
            ("idor", "Object identifier manipulation",
             "Compare two accounts horizontally and vertically for "
             "object-level authorisation failures."),
            ("ssrf", "Server-side request surface",
             "Probe internal addresses through an out-of-band listener; "
             "cloud metadata remains blocked by default."),
            (".git", "Exposed version-control data",
             "Check whether the repository contents are downloadable and "
             "contain credentials or source."),
            ("admin", "Administrative surface identified",
             "Check default credentials, authorisation on admin routes "
             "and function-level access control."),
        ],
        "generic": ("Enumerate the web surface before exploiting",
                    "robots.txt, sitemap, page source, JavaScript bundles, "
                    "virtual hosts and technology versions."),
    },
    "ad": {
        "title": "Active Directory specialist",
        "focus": "SMB, LDAP, Kerberos and Active Directory: null sessions, "
                 "roasting, delegation, ACL abuse, ADCS and credential reuse.",
        "signals": [
            ("smb", "SMB service in evidence",
             "Test null-session share and user enumeration and read the "
             "password policy before any spraying."),
            ("kerberos", "Kerberos in evidence",
             "Check AS-REP roasting for accounts without pre-authentication "
             "and Kerberoasting for service accounts."),
            ("ldap", "LDAP service in evidence",
             "Attempt an anonymous bind and search user descriptions, "
             "which frequently contain passwords."),
            ("bloodhound", "BloodHound data referenced",
             "Review shortest paths to Domain Admins and ACL abuse edges "
             "before acting on any single path."),
            ("adcs", "Certificate services referenced",
             "Review ESC1-ESC15 conditions with certipy templates."),
            ("winrm", "WinRM service in evidence",
             "Test discovered credentials through the credential-reuse "
             "matrix at a safe rate."),
        ],
        "generic": ("Enumerate directory services first",
                    "SMB shares, LDAP naming contexts, Kerberos pre-auth "
                    "posture and the password policy."),
    },
    "forensics": {
        "title": "Forensics specialist",
        "focus": "Files, captures, images, audio, logs and memory artefacts: "
                 "metadata, embedded data, deleted entries and timelines.",
        "signals": [
            ("pcap", "Packet capture in evidence",
             "Follow conversations, extract transferred files and search "
             "for credentials and flags in cleartext protocols."),
            ("exif", "Image metadata in evidence",
             "Extract EXIF including GPS, check LSB channels and "
             "appended archives."),
            ("deleted", "Deleted artefacts referenced",
             "Carve unallocated space and compare timestamps against "
             "the surrounding timeline."),
            ("strings", "Strings output referenced",
             "Correlate interesting strings with embedded signatures "
             "and triage offsets."),
            ("spectrogram", "Audio artefact referenced",
             "Inspect the spectrogram and test DTMF and morse decoding."),
        ],
        "generic": ("Triage before deep carving",
                    "File type, hashes, entropy, strings, metadata and "
                    "embedded signatures, then build a timeline."),
    },
    "crypto": {
        "title": "Cryptography specialist",
        "focus": "Encodings, classical ciphers, hashes, RSA and symmetric "
                 "constructions, and weak randomness.",
        "signals": [
            ("rsa", "RSA parameters in evidence",
             "Check small modulus, small exponent, shared primes and "
             "textbook RSA without padding."),
            ("xor", "XOR construction in evidence",
             "Brute-force single-byte keys first, then repeating-key "
             "analysis by key length."),
            ("base64", "Encoded layers in evidence",
             "Peel layers from the outside in with the chained decoder "
             "or a solver recipe."),
            ("hash", "Hash values in evidence",
             "Identify the algorithm, then queue a cracking job with "
             "the appropriate format."),
            ("ecb", "ECB mode referenced",
             "Look for block repetition and cut-and-paste structure."),
        ],
        "generic": ("Identify the construction first",
                    "Encoding, classical cipher, hash or public-key "
                    "parameters each demand a different tool."),
    },
    "apk": {
        "title": "Android specialist",
        "focus": "APK static and dynamic analysis: manifest attack surface, "
                 "exported components, embedded secrets, Frida hooks and "
                 "repacking for laboratory devices.",
        "signals": [
            ("exported", "Exported components in evidence",
             "Test exported activities, providers and receivers with "
             "directed intents on a laboratory device."),
            ("debuggable", "Debuggable build indicated",
             "Use run-as to inspect shared preferences and databases."),
            ("cleartext", "Cleartext traffic permitted",
             "Intercept traffic through a proxy on the laboratory "
             "device and review credentials in transit."),
            ("pinning", "Certificate pinning referenced",
             "Apply the Frida pinning-bypass template on an emulator "
             "or owned device only."),
            ("secret", "Embedded secret candidates",
             "Verify each candidate against the service it belongs to; "
             "rotate anything real that was exposed."),
        ],
        "generic": ("Complete the static autopsy first",
                    "Manifest, permissions, exported components, DEX "
                    "strings and native libraries before dynamic work."),
    },
}

CLASSIFICATIONS = ("confirmed", "lead", "false-positive")
_FLAG_LIKE = re.compile(r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}")
_CONFIRM_WORDS = ("confirmed", "verified", "successful", "succeeded",
                  "open port", "exported=true", "debuggable=true",
                  "null session", "anonymous login", "200 ok")
_SPECULATIVE = ("maybe", "possibly", "might", "could be", "unknown",
                "generic", "no evidence")


def _scrub(text: str) -> str:
    return _FLAG_LIKE.sub("[flag redacted]", text or "")


def list_specialists() -> list[dict]:
    return [{"key": key, "title": spec["title"], "focus": spec["focus"]}
            for key, spec in SPECIALISTS.items()]


def build_context(store, challenge_id: int | None = None,
                  extra: str = "") -> str:
    """Assemble the review context from a challenge. Secrets are masked."""
    parts = []
    if challenge_id is not None and store is not None:
        ch = store.require_challenge(challenge_id)
        parts.append(
            f"Challenge: {ch['name']} (category {ch['category']}, "
            f"{ch['points']} points, status {ch['status']}, "
            f"target {ch['target'] or 'none'})")
        if ch.get("description"):
            parts.append("Description: " + ch["description"][:2000])
        notes = store.list_notes(challenge_id)
        if notes:
            parts.append("Notes:\n" + "\n".join(
                "- " + n["body"][:500] for n in notes[-20:]))
        loot = store.list_loot(challenge_id)
        if loot:
            parts.append("Loot (values masked):\n" + "\n".join(
                f"- {item['kind']}: {item['label'] or 'unlabelled'} "
                f"(source: {item['source'] or 'unspecified'})"
                for item in loot[-30:]))
        timeline = store.list_timeline(challenge_id)
        if timeline:
            parts.append("Recent activity:\n" + "\n".join(
                f"- {event['event']}: {event['detail'][:200]}"
                for event in timeline[-20:]))
    if extra:
        parts.append("Operator context:\n" + extra[:4000])
    return "\n\n".join(parts)[:12000]


def _offline_findings(key: str, context: str) -> list[dict]:
    spec = SPECIALISTS[key]
    lowered = context.lower()
    findings = []
    for needle, title, action in spec["signals"]:
        if needle in lowered:
            findings.append({
                "specialist": key,
                "title": title,
                "detail": f"The context mentions '{needle}', which matches "
                          f"this specialist's review area.",
                "evidence": f"keyword: {needle}",
                "confidence": "medium",
                "proposed_action": action,
            })
    if not findings:
        title, action = spec["generic"]
        findings.append({
            "specialist": key,
            "title": title,
            "detail": "No specific signal for this specialism was found in "
                      "the context; this is a starting direction only.",
            "evidence": "",
            "confidence": "low",
            "proposed_action": action,
        })
    return findings


def _parse_findings(key: str, text: str) -> list[dict]:
    """Extract a JSON findings list from a provider reply, defensively."""
    match = re.search(r"\[.*\]", text or "", re.DOTALL)
    if not match:
        return []
    try:
        raw = json.loads(match.group(0))
    except json.JSONDecodeError:
        return []
    findings = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict) or not item.get("title"):
            continue
        findings.append({
            "specialist": key,
            "title": _scrub(str(item["title"]))[:200],
            "detail": _scrub(str(item.get("detail", "")))[:1000],
            "evidence": _scrub(str(item.get("evidence", "")))[:500],
            "confidence": str(item.get("confidence", "medium")).lower()
            if str(item.get("confidence", "")).lower()
            in ("low", "medium", "high") else "medium",
            "proposed_action": _scrub(str(item.get("proposed_action", "")))[:500],
        })
    return findings[:10]


def _provider_call(store, prompt: str, opener=None, timeout: int = 60) -> str:
    api_key = store.get_secret("ai_api_key")
    endpoint = store.get_meta("ai_endpoint", hints_mod.DEFAULT_ENDPOINT)
    model = store.get_meta("ai_model", hints_mod.DEFAULT_MODEL)
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system",
             "content": "You are a formal CTF analysis specialist. You "
                        "propose; you never execute. Never reveal or "
                        "guess a flag."},
            {"role": "user", "content": prompt}],
        "temperature": 0.2,
    }).encode("utf-8")
    request = urllib.request.Request(
        endpoint + "/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"})
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def _ai_findings(store, key: str, context: str, opener=None) -> list[dict]:
    spec = SPECIALISTS[key]
    prompt = (
        f"You are the {spec['title']} in a CTF review panel. Focus: "
        f"{spec['focus']}\nReview the challenge context below and return "
        "ONLY a JSON list of findings. Each finding is an object with "
        "title, detail, evidence (quote the concrete indicator), "
        "confidence (low, medium or high) and proposed_action. Propose "
        "actions for operator approval; do not claim anything was "
        "executed.\n\nContext:\n" + context)
    return _parse_findings(key, _provider_call(store, prompt, opener=opener))


def criticise(findings: list[dict], store=None, opener=None) -> list[dict]:
    """Classify each finding. Uses the provider when configured and an
    opener/key is available; otherwise deterministic rules."""
    if store is not None and store.get_secret("ai_api_key") and findings:
        try:
            prompt = (
                "You are the critic in a CTF review panel. Classify each "
                "finding below as confirmed (concrete evidence in the "
                "context), lead (plausible, needs verification) or "
                "false-positive (unsupported or contradicted). Return "
                "ONLY a JSON list of objects with index, classification "
                "and reason.\n\nFindings:\n" + json.dumps(
                    [{k: f.get(k, "") for k in
                      ("specialist", "title", "detail", "evidence",
                       "confidence")} for f in findings]))
            text = _provider_call(store, prompt, opener=opener)
            match = re.search(r"\[.*\]", text or "", re.DOTALL)
            verdicts = json.loads(match.group(0)) if match else []
            by_index = {}
            for verdict in verdicts if isinstance(verdicts, list) else []:
                if isinstance(verdict, dict):
                    by_index[int(verdict.get("index", -1))] = verdict
            reviewed = []
            for index, finding in enumerate(findings):
                verdict = by_index.get(index, {})
                classification = str(verdict.get("classification", "")).lower()
                if classification not in CLASSIFICATIONS:
                    classification, reason = _rule_verdict(finding)
                else:
                    reason = _scrub(str(verdict.get("reason", "")))[:500] \
                        or "Classified by the critic model."
                reviewed.append({**finding, "classification": classification,
                                 "critic_reason": reason})
            return reviewed
        except Exception:
            pass  # fall through to the rule-based critic
    return [{**finding,
             "classification": _rule_verdict(finding)[0],
             "critic_reason": _rule_verdict(finding)[1]}
            for finding in findings]


def _rule_verdict(finding: dict) -> tuple[str, str]:
    text = " ".join(str(finding.get(k, "")) for k in
                    ("title", "detail", "evidence")).lower()
    if any(word in text for word in _CONFIRM_WORDS) and finding.get("evidence"):
        return ("confirmed",
                "The finding cites concrete evidence with a confirmation "
                "indicator in the context.")
    if not finding.get("evidence") and (
            finding.get("confidence") == "low"
            or any(word in text for word in _SPECULATIVE)):
        return ("false-positive",
                "No concrete evidence supports this finding; it is "
                "speculative and should not consume operator time.")
    return ("lead",
            "Plausible and consistent with the context, but not yet "
            "verified; confirm before acting.")


def run_panel(store, challenge_id: int | None = None, context: str = "",
              specialists: list[str] | None = None, consent: bool = False,
              opener=None) -> dict:
    """Run the specialist panel in parallel, then the critic.

    Consent is required whenever challenge data or operator context is
    reviewed, whether or not a provider is configured, so the boundary
    is identical in both modes.
    """
    keys = [k for k in (specialists or list(SPECIALISTS))
            if k in SPECIALISTS]
    if not keys:
        raise ValueError("Select at least one specialist: "
                         + ", ".join(SPECIALISTS))
    if (challenge_id is not None or context) and not consent:
        raise ValueError(
            "Reviewing challenge context with the agent panel requires "
            "explicit consent. Nothing has been sent anywhere.")
    full_context = build_context(store, challenge_id, context)
    configured = bool(store is not None and store.get_secret("ai_api_key"))
    source = "ai" if configured else "offline"

    def work(key: str) -> list[dict]:
        if configured:
            try:
                findings = _ai_findings(store, key, full_context,
                                        opener=opener)
                if findings:
                    return findings
            except Exception:
                pass
            return _offline_findings(key, full_context)
        return _offline_findings(key, full_context)

    with ThreadPoolExecutor(max_workers=min(5, len(keys))) as pool:
        grouped = list(pool.map(work, keys))
    findings = [finding for group in grouped for finding in group]
    reviewed = criticise(findings,
                         store=store if configured else None,
                         opener=opener)
    for finding in reviewed:
        finding["requires_approval"] = True
    summary = {name: sum(1 for f in reviewed
                          if f["classification"] == name)
               for name in CLASSIFICATIONS}
    result = {
        "source": source,
        "specialists": keys,
        "findings": reviewed,
        "summary": summary,
        "note": "Agents propose only. No command has been executed; every "
                "proposed action requires explicit operator approval "
                "through the safe execution gate.",
    }
    if store is not None and challenge_id is not None:
        store.log_event(
            challenge_id, "agent_review",
            f"Panel ({source}) reviewed by {', '.join(keys)}: "
            f"{summary['confirmed']} confirmed, {summary['lead']} leads, "
            f"{summary['false-positive']} false positives.")
    return result
