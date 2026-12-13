"""Beginner and professional interface modes, glossary and guided steps."""
from __future__ import annotations

MODES = ("beginner", "pro")

GLOSSARY = {
    "CTF": "Capture The Flag: a security competition built from graded "
           "challenges, each hiding a flag string.",
    "Flag": "The proof string a challenge expects, usually in the form "
            "name{...}.",
    "Reconnaissance": "Structured discovery of a target: hosts, ports, "
                      "services, versions and content.",
    "Playbook": "A formal checklist for one service or technique, with "
                "commands presented for review before execution.",
    "Loot": "Material collected during a challenge: usernames, passwords, "
            "hashes, keys and tokens, stored encrypted.",
    "IDOR": "Insecure Direct Object Reference: accessing another user's "
            "object by changing an identifier the server fails to check.",
    "SSRF": "Server-Side Request Forgery: making a server request an "
            "address of the attacker's choosing.",
    "XXE": "XML External Entity injection: abusing XML parsers that "
           "resolve external entities.",
    "SSTI": "Server-Side Template Injection: injecting template syntax "
            "that the server evaluates.",
    "Privilege escalation": "Moving from a low-privilege account to "
                            "administrator or root on the same machine.",
    "Pivoting": "Using a compromised host as a relay into networks that "
                "are not directly reachable.",
    "OOB": "Out of band: confirming a blind vulnerability through a "
           "separate channel, such as a callback listener.",
    "Hash": "A fixed-length fingerprint of data. Password hashes are "
            "attacked by guessing inputs, not by reversing the function.",
    "XOR": "Exclusive-or. With a single-byte key it is brute-forced "
           "trivially; key reuse destroys its security.",
    "JWT": "JSON Web Token: a signed token whose header, payload and "
           "signature must each be verified by the server.",
    "APK": "Android application package: a ZIP containing DEX bytecode, "
           "resources, native libraries and a manifest.",
    "Frida": "A dynamic instrumentation toolkit that hooks functions in a "
             "running application for authorised analysis.",
    "ADCS": "Active Directory Certificate Services; misconfigurations "
            "(ESC1-ESC15) can allow certificate-based impersonation.",
    "Kerberoasting": "Requesting Kerberos service tickets and cracking "
                     "their encrypted portion offline.",
    "Writeup": "A structured report of how a challenge was solved, "
               "generated here from notes, timeline and evidence.",
}

GUIDED_STEPS = {
    "dashboard": [
        "Create a challenge for the task in front of you.",
        "Record the flag format if the platform states one.",
        "Work in the module that matches the artefact you received.",
    ],
    "triage": [
        "Upload the challenge file; nothing leaves this machine.",
        "Read the real file type, strings and embedded signatures.",
        "Follow the suggested category and next steps.",
    ],
    "crypto": [
        "Paste encoded text into the chained decoder first.",
        "Identify hashes before attempting to crack them.",
        "For RSA, enter n, e and c; small factors are found automatically.",
    ],
    "target": [
        "Enter the target IP address given by the platform.",
        "Run the staged reconnaissance commands in your terminal, or "
        "through the safe terminal after confirmation.",
        "Enter the open ports to receive per-service playbooks.",
    ],
    "apk": [
        "Upload the APK for static autopsy.",
        "Review exported components, permissions and embedded secrets.",
        "Use the dynamic lab only on an emulator or your own device.",
    ],
    "training": [
        "Start with level 1 encoding challenges.",
        "Use the hint on each card before opening the hint ladder.",
        "Daily challenge and badges track steady progress.",
    ],
}


def get_mode(store) -> dict:
    mode = store.get_meta("ui_mode", "beginner") if store is not None else "beginner"
    if mode not in MODES:
        mode = "beginner"
    return {"mode": mode,
            "density": "comfortable" if mode == "beginner" else "compact",
            "show_guidance": mode == "beginner"}


def set_mode(store, mode: str) -> dict:
    if mode not in MODES:
        raise ValueError(f"Unknown interface mode: {mode}")
    store.set_meta("ui_mode", mode)
    return get_mode(store)
