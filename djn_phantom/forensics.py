"""Forensics support: tool detection, command templates, output parsers,
indicator-of-compromise extraction and timeline construction.

Nothing in this module executes external tools. It detects whether the
standard Kali forensics tools are installed, provides copy-ready
command templates for them, and parses their textual output (or JSON,
where the tool supports it) into structured findings. Timeline
construction merges plain-text logs and CSV exports, including EVTX
exports with TimeCreated and EventID columns.
"""
from __future__ import annotations

import csv
import io
import json
import re
import shlex
import shutil
from datetime import datetime, timezone

FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")


# --------------------------------------------------------------------------
# Tool detection and command templates
# --------------------------------------------------------------------------

_FORENSICS_TOOLS = [
    ("volatility3", ["vol", "vol3", "volatility3"], "volatility3",
     "Memory forensics framework (Volatility 3)."),
    ("yara", ["yara"], "yara",
     "Pattern matching for malware identification."),
    ("capa", ["capa"], "capa",
     "Identify capabilities in executable files (FLARE capa)."),
    ("floss", ["floss"], "floss",
     "Extract obfuscated strings from malware (FLARE FLOSS)."),
]


def detect_forensics_tools(which=shutil.which) -> list[dict]:
    """Report which external forensics tools are installed."""
    tools = []
    for name, aliases, package, purpose in _FORENSICS_TOOLS:
        path = None
        found_as = None
        for alias in aliases:
            path = which(alias)
            if path:
                found_as = alias
                break
        tools.append({
            "name": name,
            "aliases": aliases,
            "installed": bool(path),
            "path": path,
            "found_as": found_as,
            "install_command": "" if path else f"sudo apt install -y {package}",
            "purpose": purpose,
        })
    return tools


def _vol_binary() -> str:
    for alias in ("vol", "vol3", "volatility3"):
        if shutil.which(alias):
            return alias
    return "vol"


def volatility_commands(image: str = "") -> list[dict]:
    """Copy-ready Volatility 3 command templates for a memory image."""
    target = shlex.quote(image or "memory.raw")
    vol = _vol_binary()
    templates = [
        ("Image information", f"{vol} -f {target} banners.Banners",
         "Identify the operating system and kernel banner."),
        ("Process list", f"{vol} -f {target} windows.pslist",
         "List processes (use linux.pslist or mac.pslist as appropriate)."),
        ("Process tree", f"{vol} -f {target} windows.pstree",
         "Show parent-child process relationships."),
        ("Command lines", f"{vol} -f {target} windows.cmdline",
         "Recover the command line of each process."),
        ("Network connections", f"{vol} -f {target} windows.netscan",
         "List network connections and listening sockets."),
        ("Injected code", f"{vol} -f {target} windows.malfind",
         "Find injected or hollowed memory regions."),
        ("Loaded DLLs", f"{vol} -f {target} windows.dlllist",
         "List DLLs loaded by each process."),
        ("Registry hives", f"{vol} -f {target} windows.registry.hivelist",
         "Locate registry hives in memory."),
        ("Password hashes", f"{vol} -f {target} windows.hashdump",
         "Dump local account password hashes."),
        ("Files in memory", f"{vol} -f {target} windows.filescan",
         "Scan for file objects; dump with windows.dumpfiles."),
    ]
    return [{"name": name, "command": command, "purpose": purpose}
            for name, command, purpose in templates]


def yara_commands(rules: str = "", target: str = "") -> list[dict]:
    """Copy-ready YARA command templates."""
    rule_file = shlex.quote(rules or "rules.yar")
    scan_target = shlex.quote(target or "sample.bin")
    templates = [
        ("Scan a file", f"yara {rule_file} {scan_target}",
         "Report which rules match the target."),
        ("Scan with matched strings",
         f"yara -s {rule_file} {scan_target}",
         "Show offsets and contents of matched strings."),
        ("Scan with metadata",
         f"yara -m -s {rule_file} {scan_target}",
         "Include rule metadata in the output."),
        ("Recursive directory scan",
         f"yara -r -s {rule_file} {scan_target}",
         "Scan a directory tree recursively."),
        ("Count matches only",
         f"yara -c {rule_file} {scan_target}",
         "Print only the number of matches per rule."),
    ]
    return [{"name": name, "command": command, "purpose": purpose}
            for name, command, purpose in templates]


def capa_commands(sample: str = "") -> list[dict]:
    """Copy-ready capa command templates."""
    target = shlex.quote(sample or "sample.exe")
    templates = [
        ("Capability summary", f"capa {target}",
         "List the capabilities identified in the sample."),
        ("Verbose capabilities", f"capa -v {target}",
         "Show namespaces, ATT&CK mappings and match locations."),
        ("JSON output", f"capa --json {target}",
         "Machine-readable output for further parsing."),
        ("Shellcode analysis", f"capa -f sc32 {target}",
         "Analyse raw 32-bit shellcode (use sc64 for 64-bit)."),
    ]
    return [{"name": name, "command": command, "purpose": purpose}
            for name, command, purpose in templates]


def floss_commands(sample: str = "") -> list[dict]:
    """Copy-ready FLOSS command templates."""
    target = shlex.quote(sample or "sample.exe")
    templates = [
        ("All string types", f"floss {target}",
         "Extract static, stack, tight and decoded strings."),
        ("Decoded strings only", f"floss --only decoded {target}",
         "Show strings recovered by emulation-based decoding."),
        ("Stack strings only", f"floss --only stack {target}",
         "Show strings constructed on the stack."),
        ("Static strings only", f"floss --only static {target}",
         "Show plain static strings with a minimum length filter."),
        ("JSON output", f"floss --json {target}",
         "Machine-readable output for further parsing."),
    ]
    return [{"name": name, "command": command, "purpose": purpose}
            for name, command, purpose in templates]


# --------------------------------------------------------------------------
# Indicator extraction
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b"
                           r"|\b[0-9a-fA-F]{64}\b")
_WINDOWS_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|\\\\)[^\s\"'<>|]+")
_UNIX_PATH_RE = re.compile(
    r"(?<![\w:/.-])/(?:[\w.+-]+/)+[\w.+-]+")
# Extensions that make a dotted token a file name rather than a domain.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "txt", "log", "csv", "json", "xml", "py", "ps1",
    "bat", "cmd", "doc", "docx", "xls", "xlsx", "pdf", "zip", "rar", "7z",
    "png", "jpg", "jpeg", "gif", "bmp", "bin", "dat", "tmp", "ini", "cfg",
    "conf", "sh", "js", "html", "htm", "php", "asp", "aspx", "jsp", "jar",
    "msi", "vbs", "scr", "com", "pdb", "lib", "obj", "o", "so", "dylib",
    "raw", "img", "iso", "vmdk", "evtx", "yar", "yara", "md", "db", "sqlite",
}


def _dedupe(values) -> list:
    seen = set()
    out = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def extract_iocs(text: str) -> dict:
    """Extract indicators of compromise from arbitrary text.

    Returns URLs, domains (including URL hostnames), IPv4 addresses,
    e-mail addresses, MD5/SHA-1/SHA-256 hashes, possible flags and
    Windows/Unix file paths. Every list is deduplicated, preserving
    first-occurrence order.
    """
    text = text or ""
    urls = _dedupe(u.rstrip(".,;:") for u in _URL_RE.findall(text))
    emails = _dedupe(_EMAIL_RE.findall(text))
    ipv4 = _dedupe(
        ip for ip in _IPV4_RE.findall(text)
        if all(int(octet) <= 255 for octet in ip.split(".")))
    domains = []
    for url in urls:
        host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        host = host.split("@")[-1]
        if host and not _IPV4_RE.fullmatch(host):
            domains.append(host.lower())
    email_domains = {e.split("@")[-1].lower() for e in emails}
    for match in _DOMAIN_RE.findall(text):
        domain = match.lower()
        tld = domain.rsplit(".", 1)[-1]
        if tld in _FILE_EXTENSIONS:
            continue
        if _IPV4_RE.fullmatch(domain):
            continue
        domains.append(domain)
    domains = _dedupe(d for d in domains if d not in email_domains
                      or d in {u.split("/")[2].lower() if "://" in u else ""
                               for u in urls})
    hashes = {"md5": [], "sha1": [], "sha256": []}
    for token in _HEX_TOKEN_RE.findall(text):
        lowered = token.lower()
        if len(token) == 32:
            hashes["md5"].append(lowered)
        elif len(token) == 40:
            hashes["sha1"].append(lowered)
        elif len(token) == 64:
            hashes["sha256"].append(lowered)
    hashes = {kind: _dedupe(values) for kind, values in hashes.items()}
    windows_paths = _dedupe(
        p.rstrip(".,;:") for p in _WINDOWS_PATH_RE.findall(text))
    unix_paths = []
    for path in _UNIX_PATH_RE.findall(text):
        cleaned = path.rstrip(".,;:")
        # Skip date-like fragments and URL path tails.
        if re.fullmatch(r"/\d{1,4}/\d{1,2}/\d{1,4}", cleaned):
            continue
        unix_paths.append(cleaned)
    unix_paths = _dedupe(unix_paths)
    flags = _dedupe(FLAG_RE.findall(text))
    return {
        "urls": urls,
        "domains": domains,
        "ipv4": ipv4,
        "emails": emails,
        "hashes": hashes,
        "flags": flags,
        "file_paths": {"windows": windows_paths, "unix": unix_paths},
        "windows_paths": windows_paths,
        "unix_paths": unix_paths,
    }


def _empty_iocs() -> dict:
    return extract_iocs("")


def _merge_iocs(collected: list[dict]) -> dict:
    merged = _empty_iocs()
    for iocs in collected:
        for key in ("urls", "domains", "ipv4", "emails", "flags"):
            merged[key] = _dedupe(merged[key] + iocs.get(key, []))
        for kind in ("md5", "sha1", "sha256"):
            merged["hashes"][kind] = _dedupe(
                merged["hashes"][kind] + iocs.get("hashes", {}).get(kind, []))
        for kind in ("windows", "unix"):
            merged["file_paths"][kind] = _dedupe(
                merged["file_paths"][kind]
                + iocs.get("file_paths", {}).get(kind, []))
    merged["windows_paths"] = merged["file_paths"]["windows"]
    merged["unix_paths"] = merged["file_paths"]["unix"]
    return merged


# --------------------------------------------------------------------------
# Volatility output parsing
# --------------------------------------------------------------------------

_SUSPICIOUS_PROCESSES = {
    "mimikatz.exe", "psexec.exe", "psexesvc.exe", "nc.exe", "ncat.exe",
    "netcat.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe",
    "cmd.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
    "procdump.exe", "gsecdump.exe", "wce.exe", "fgdump.exe",
}
# Volatility 3 pslist: PID PPID ImageFileName Offset(V) Threads Handles ...
_VOL3_PS_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)"
    r"(?:\s+(\S+))?(?:\s+(\S+))?(?:\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}))?")
# Volatility 2 pslist: Offset(V) Name PID PPID Thds Hnds Sess Wow64 Start
_VOL2_PS_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)")
# netscan: Offset Proto LocalAddr ForeignAddr State PID Owner Created
_NETSCAN_RE = re.compile(
    r"^\s*(?:0x[0-9a-fA-F]+\s+)?(TCPv4|TCPv6|UDPv4|UDPv6|TCP|UDP)\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)")


def parse_volatility_output(text: str) -> dict:
    """Parse Volatility pslist/pstree/netscan style output."""
    text = text or ""
    processes: list[dict] = []
    connections: list[dict] = []
    findings: list[str] = []
    seen_pids = set()
    for line in text.splitlines():
        match = _VOL3_PS_RE.match(line)
        if match and match.group(3).lower() not in ("imagefilename",):
            pid = int(match.group(1))
            if pid not in seen_pids:
                seen_pids.add(pid)
                processes.append({
                    "pid": pid,
                    "ppid": int(match.group(2)),
                    "name": match.group(3),
                    "offset": match.group(4),
                    "threads": int(match.group(5)),
                    "handles": int(match.group(6)),
                    "create_time": match.group(9) or "",
                    "raw": line.strip(),
                })
            continue
        match = _VOL2_PS_RE.match(line)
        if match:
            pid = int(match.group(3))
            if pid not in seen_pids:
                seen_pids.add(pid)
                processes.append({
                    "pid": pid,
                    "ppid": int(match.group(4)),
                    "name": match.group(2),
                    "offset": match.group(1),
                    "threads": int(match.group(5)),
                    "handles": int(match.group(6)),
                    "create_time": "",
                    "raw": line.strip(),
                })
            continue
        match = _NETSCAN_RE.match(line)
        if match:
            connections.append({
                "protocol": match.group(1),
                "local_address": match.group(2),
                "foreign_address": match.group(3),
                "state": match.group(4),
                "pid": int(match.group(5)),
                "owner": match.group(6),
                "raw": line.strip(),
            })
    names_by_pid = {p["pid"]: p["name"] for p in processes}
    for process in processes:
        if process["name"].lower() in _SUSPICIOUS_PROCESSES:
            findings.append(
                f"Suspicious process: {process['name']} "
                f"(PID {process['pid']}, parent PID {process['ppid']}"
                + (f" {names_by_pid[process['ppid']]}"
                   if process["ppid"] in names_by_pid else "")
                + ").")
        parent = names_by_pid.get(process["ppid"], "").lower()
        if process["name"].lower() in ("svchost.exe", "lsass.exe",
                                       "csrss.exe", "smss.exe") \
                and parent and parent not in ("services.exe", "wininit.exe",
                                              "smss.exe", "system"):
            findings.append(
                f"Unusual parent for {process['name']} (PID "
                f"{process['pid']}): parent is {names_by_pid[process['ppid']]}.")
    for connection in connections:
        if connection["state"].upper() == "ESTABLISHED":
            findings.append(
                f"Established {connection['protocol']} connection "
                f"{connection['local_address']} -> "
                f"{connection['foreign_address']} "
                f"({connection['owner']}, PID {connection['pid']}).")
    return {
        "processes": processes,
        "connections": connections,
        "findings": findings,
        "possible_flags": _dedupe(FLAG_RE.findall(text)),
        "iocs": extract_iocs(text),
        "summary": {"process_count": len(processes),
                    "connection_count": len(connections)},
    }


# --------------------------------------------------------------------------
# YARA output parsing
# --------------------------------------------------------------------------

_YARA_STRING_RE = re.compile(r"^\s*(0x[0-9a-fA-F]+):(\$\w*):\s*(.*)$")


def parse_yara_output(text: str) -> dict:
    """Parse YARA CLI output (plain, -s, -m) or JSON output."""
    text = text or ""
    matches: list[dict] = []
    stripped = text.strip()
    if stripped.startswith(("[", "{")):
        try:
            payload = json.loads(stripped)
            entries = payload if isinstance(payload, list) else [payload]
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                strings = []
                for item in entry.get("strings", []) or []:
                    if isinstance(item, dict):
                        strings.append({
                            "offset": item.get("offset"),
                            "identifier": item.get("identifier", ""),
                            "data": str(item.get("data", ""))[:200],
                        })
                matches.append({
                    "rule": entry.get("rule", ""),
                    "namespace": entry.get("namespace", ""),
                    "target": entry.get("target", entry.get("file", "")),
                    "strings": strings,
                })
            return _yara_result(matches, text)
        except (json.JSONDecodeError, ValueError):
            pass
    current: dict | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        string_match = _YARA_STRING_RE.match(line)
        if string_match and current is not None:
            current["strings"].append({
                "offset": string_match.group(1),
                "identifier": string_match.group(2),
                "data": string_match.group(3).strip()[:200],
            })
            continue
        # Match line: RuleName [meta=value,...] target/path
        meta_match = re.match(r"^(\S+)\s+\[(.*)\]\s+(\S.*)$", line.strip())
        plain_match = re.match(r"^(\S+)\s+(\S.*)$", line.strip())
        if meta_match:
            current = {"rule": meta_match.group(1), "namespace": "",
                       "target": meta_match.group(3).strip(),
                       "meta": meta_match.group(2), "strings": []}
            matches.append(current)
        elif plain_match and not line.startswith((" ", "\t")):
            current = {"rule": plain_match.group(1), "namespace": "",
                       "target": plain_match.group(2).strip(),
                       "strings": []}
            matches.append(current)
    return _yara_result(matches, text)


def _yara_result(matches: list[dict], text: str) -> dict:
    findings = [
        f"YARA rule '{m['rule']}' matched {m['target']}"
        + (f" ({len(m['strings'])} string match(es))" if m["strings"] else "")
        + "."
        for m in matches
    ]
    return {
        "matches": matches,
        "findings": findings,
        "possible_flags": _dedupe(FLAG_RE.findall(text)),
        "iocs": extract_iocs(text),
        "summary": {"match_count": len(matches),
                    "rules": _dedupe(m["rule"] for m in matches)},
    }


# --------------------------------------------------------------------------
# capa output parsing
# --------------------------------------------------------------------------

_ATTACK_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CAPA_META_RE = re.compile(
    r"^\s*(namespace|ATT&CK|MBC|author|scope|references?)\s*:?\s{2,}(.*)$"
    r"|^\s*(namespace|ATT&CK|MBC|author|scope|references?)\s*:\s*(.*)$", re.I)


def parse_capa_output(text: str) -> dict:
    """Parse capa output in text (default/verbose) or --json form."""
    text = text or ""
    capabilities: list[dict] = []
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            rules = payload.get("rules", {})
            if isinstance(rules, dict):
                for name, rule in rules.items():
                    meta = rule.get("meta", {}) if isinstance(rule, dict) else {}
                    attack = []
                    for entry in meta.get("attack", []) or []:
                        if isinstance(entry, dict):
                            attack.append({
                                "tactic": entry.get("tactic", ""),
                                "technique": entry.get("technique", ""),
                                "subtechnique": entry.get("subtechnique", ""),
                                "id": entry.get("id", ""),
                            })
                    mbc = []
                    for entry in meta.get("mbc", []) or []:
                        if isinstance(entry, dict):
                            mbc.append({
                                "objective": entry.get("objective", ""),
                                "behavior": entry.get("behavior", ""),
                                "id": entry.get("id", ""),
                            })
                    capabilities.append({
                        "name": name,
                        "namespace": meta.get("namespace", ""),
                        "attack": attack,
                        "mbc": mbc,
                    })
            if capabilities:
                return _capa_result(capabilities, text)
        except (json.JSONDecodeError, ValueError):
            pass
    current: dict | None = None
    in_capabilities = False
    lines = text.splitlines()
    for line_index, raw_line in enumerate(lines):
        line = raw_line.rstrip()
        stripped_line = line.strip()
        if not stripped_line:
            continue
        lowered = stripped_line.lower()
        if lowered.startswith(("capabilit", "attack", "mbc")) \
                and stripped_line.endswith(":"):
            in_capabilities = True
            current = None
            continue
        if set(stripped_line) <= set("-=+_ "):
            continue
        meta_match = _CAPA_META_RE.match(line)
        if meta_match and current is not None:
            key = (meta_match.group(1) or meta_match.group(3)).lower()
            value = (meta_match.group(2)
                     or meta_match.group(4) or "").strip()
            if key == "namespace":
                current["namespace"] = value
            elif key == "att&ck":
                technique_id = _ATTACK_ID_RE.search(value)
                current["attack"].append({
                    "tactic": value.split("::")[0].strip()
                    if "::" in value else "",
                    "technique": value,
                    "subtechnique": "",
                    "id": technique_id.group(0) if technique_id else "",
                })
            elif key == "mbc":
                current["mbc"].append({"objective": "", "behavior": value,
                                        "id": ""})
            continue
        # Capability lines: indented or bulleted names, or a name line
        # that is followed by metadata. Table rows separate the name
        # from its namespace with two or more spaces.
        is_bullet = stripped_line.startswith(("-", "*", "•"))
        name = stripped_line.lstrip("-*• ").strip()
        table = re.split(r"\s{2,}", name)
        if len(table) >= 2 and "/" in table[-1]:
            name = table[0]
            namespace = table[-1]
        else:
            namespace = ""
        if lowered.startswith(("md5", "sha1", "sha256", "path", "timestamp",
                               "capa version", "os", "format", "arch",
                               "analysis", "extractor", "base address",
                               "rules", "function count", "total rules")):
            current = None
            continue
        # In verbose output a capability name at column zero is
        # followed by indented metadata lines (namespace, ATT&CK).
        followed_by_meta = any(
            _CAPA_META_RE.match(following)
            for following in lines[line_index + 1:line_index + 3]
            if following.strip())
        if is_bullet or in_capabilities or raw_line[:1] in (" ", "\t") \
                or namespace or followed_by_meta:
            if name and len(name) < 200:
                current = {"name": name, "namespace": namespace,
                           "attack": [], "mbc": []}
                attack_id = _ATTACK_ID_RE.search(name)
                if attack_id:
                    current["attack"].append({
                        "tactic": "", "technique": name,
                        "subtechnique": "", "id": attack_id.group(0)})
                capabilities.append(current)
    # Drop duplicates created by summary plus verbose sections.
    deduped: list[dict] = []
    by_name: dict[str, dict] = {}
    for capability in capabilities:
        existing = by_name.get(capability["name"])
        if existing is None:
            by_name[capability["name"]] = capability
            deduped.append(capability)
        else:
            if capability["namespace"] and not existing["namespace"]:
                existing["namespace"] = capability["namespace"]
            for entry in capability["attack"]:
                if entry not in existing["attack"]:
                    existing["attack"].append(entry)
            for entry in capability["mbc"]:
                if entry not in existing["mbc"]:
                    existing["mbc"].append(entry)
    return _capa_result(deduped, text)


def _capa_result(capabilities: list[dict], text: str) -> dict:
    techniques = []
    for capability in capabilities:
        for entry in capability.get("attack", []):
            label = entry.get("technique") or entry.get("id", "")
            if label and label not in techniques:
                techniques.append(label)
    findings = []
    for capability in capabilities:
        suffix = ""
        if capability.get("attack"):
            suffix = " (ATT&CK: " + "; ".join(
                entry.get("technique") or entry.get("id", "")
                for entry in capability["attack"]) + ")"
        findings.append(f"Capability: {capability['name']}{suffix}.")
    return {
        "capabilities": capabilities,
        "attack_techniques": techniques,
        "findings": findings,
        "possible_flags": _dedupe(FLAG_RE.findall(text)),
        "iocs": extract_iocs(text),
        "summary": {"capability_count": len(capabilities),
                    "attack_technique_count": len(techniques)},
    }


# --------------------------------------------------------------------------
# FLOSS output parsing
# --------------------------------------------------------------------------

_FLOSS_SECTION_RE = re.compile(
    r"FLOSS\s+(static|stack|tight|decoded)\s+strings", re.I)


def parse_floss_output(text: str) -> dict:
    """Parse FLOSS output, grouping strings by extraction type."""
    text = text or ""
    grouped: dict[str, list[str]] = {
        "static": [], "stack": [], "tight": [], "decoded": [],
        "unclassified": [],
    }
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            strings = payload.get("strings", payload)
            if isinstance(strings, dict):
                for kind in ("static", "stack", "tight", "decoded"):
                    for entry in strings.get(kind + "_strings", []) or []:
                        value = (entry.get("string", "")
                                 if isinstance(entry, dict) else str(entry))
                        if value:
                            grouped[kind].append(value)
                return _floss_result(grouped, text)
        except (json.JSONDecodeError, ValueError):
            pass
    section = "unclassified"
    for line in text.splitlines():
        stripped_line = line.strip()
        if not stripped_line:
            continue
        section_match = _FLOSS_SECTION_RE.search(stripped_line)
        if section_match:
            section = section_match.group(1).lower()
            continue
        if stripped_line.startswith(("FLOSS", "WARNING", "INFO", "ERROR")) \
                or set(stripped_line) <= set("-=+_ "):
            continue
        grouped[section].append(stripped_line)
    return _floss_result(grouped, text)


def _floss_result(grouped: dict[str, list[str]], text: str) -> dict:
    all_strings = []
    for kind in ("decoded", "stack", "tight", "static", "unclassified"):
        all_strings.extend(grouped[kind])
    findings = []
    for kind in ("decoded", "stack", "tight"):
        if grouped[kind]:
            findings.append(
                f"FLOSS recovered {len(grouped[kind])} {kind} string(s); "
                "review them for URLs, commands and credentials.")
    iocs = extract_iocs("\n".join(all_strings) or text)
    if iocs["urls"]:
        findings.append("URLs in extracted strings: "
                        + ", ".join(iocs["urls"][:10]))
    return {
        "strings": all_strings,
        "static_strings": grouped["static"],
        "stack_strings": grouped["stack"],
        "tight_strings": grouped["tight"],
        "decoded_strings": grouped["decoded"],
        "findings": findings,
        "possible_flags": _dedupe(FLAG_RE.findall(text)),
        "iocs": iocs,
        "summary": {f"{kind}_count": len(grouped[kind]) for kind in grouped},
    }


# --------------------------------------------------------------------------
# Timeline construction
# --------------------------------------------------------------------------

_ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
    r"(Z|[+-]\d{2}:?\d{2})?")
_APACHE_RE = re.compile(
    r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2})")
_SYSLOG_RE = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(\d{2}:\d{2}:\d{2})\b")
_US_DATE_RE = re.compile(
    r"\b(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}:\d{2}(?::\d{2})?)\s*([AaPp][Mm])?")
_EPOCH_RE = re.compile(r"\b(1[5-9]\d{8}|2\d{9})(\.\d+)?\b")
_MONTHS = {name: i + 1 for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
_EVENT_ID_RE = re.compile(
    r"(?:Event\s*ID|EventID|event_id)\s*[:=#]?\s*(\d{1,6})", re.I)


def parse_timestamp(value: str) -> datetime | None:
    """Parse a timestamp in ISO, log, US or epoch form. Returns UTC."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    match = _ISO_RE.search(text)
    if match:
        stamp = f"{match.group(1)}T{match.group(2)}"
        zone = match.group(3)
        try:
            parsed = datetime.fromisoformat(
                stamp.replace("Z", "+00:00") if zone == "Z" else stamp)
        except ValueError:
            parsed = None
        if parsed is not None:
            if zone and zone != "Z":
                try:
                    offset = datetime.strptime(
                        zone.replace(":", ""), "%z").tzinfo
                    parsed = parsed.replace(tzinfo=offset)
                except ValueError:
                    pass
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    match = _APACHE_RE.search(text)
    if match:
        month = _MONTHS.get(match.group(2).title())
        if month:
            try:
                return datetime(
                    int(match.group(3)), month, int(match.group(1)),
                    *[int(p) for p in match.group(4).split(":")],
                    tzinfo=timezone.utc)
            except ValueError:
                return None
    match = _US_DATE_RE.search(text)
    if match:
        month, day, year = (int(match.group(1)), int(match.group(2)),
                            int(match.group(3)))
        # Values above 12 in the first field indicate day-first order.
        if month > 12 and day <= 12:
            month, day = day, month
        time_parts = [int(p) for p in match.group(4).split(":")]
        while len(time_parts) < 3:
            time_parts.append(0)
        meridiem = (match.group(5) or "").upper()
        if meridiem == "PM" and time_parts[0] < 12:
            time_parts[0] += 12
        elif meridiem == "AM" and time_parts[0] == 12:
            time_parts[0] = 0
        try:
            return datetime(year, month, day, *time_parts,
                            tzinfo=timezone.utc)
        except ValueError:
            return None
    match = _SYSLOG_RE.search(text)
    if match:
        year = datetime.now(timezone.utc).year
        try:
            return datetime(
                year, _MONTHS[match.group(1)], int(match.group(2)),
                *[int(p) for p in match.group(3).split(":")],
                tzinfo=timezone.utc)
        except ValueError:
            return None
    # ISO date only, or a bare epoch value.
    date_match = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if date_match:
        try:
            return datetime.fromisoformat(date_match.group(1)).replace(
                tzinfo=timezone.utc)
        except ValueError:
            return None
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", text):
        epoch = float(text)
        if epoch > 10 ** 12:
            epoch /= 1000.0
        try:
            return datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _find_timestamp_in_line(line: str) -> datetime | None:
    parsed = parse_timestamp(line)
    if parsed is not None:
        return parsed
    match = _EPOCH_RE.search(line)
    if match:
        try:
            return datetime.fromtimestamp(float(match.group(0)),
                                          tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


_TIME_COLUMNS = ("timecreated", "timestamp", "@timestamp", "datetime",
                 "eventtime", "time", "date", "created", "event_time",
                 "date_time", "ts")
_ID_COLUMNS = ("eventid", "event_id", "event id", "id", "eventcode")


def _parse_csv_source(name: str, content: str) -> list[dict]:
    sample = content[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(content), dialect=dialect)
    if not reader.fieldnames:
        return []
    field_map = {field.strip().lower(): field
                 for field in reader.fieldnames if field}
    time_field = next((field_map[c] for c in _TIME_COLUMNS
                       if c in field_map), None)
    date_field = field_map.get("date")
    clock_field = field_map.get("time")
    id_field = next((field_map[c] for c in _ID_COLUMNS if c in field_map),
                    None)
    events = []
    for row in reader:
        if not row or all(not (v or "").strip() for v in row.values()):
            continue
        stamp = None
        if date_field and clock_field and date_field != clock_field:
            stamp = parse_timestamp(
                f"{row.get(date_field, '')} {row.get(clock_field, '')}")
        if stamp is None and time_field:
            stamp = parse_timestamp(row.get(time_field, ""))
        if stamp is None:
            for value in row.values():
                stamp = parse_timestamp(value or "")
                if stamp is not None:
                    break
        if stamp is None:
            continue
        event_id = None
        if id_field and str(row.get(id_field, "")).strip().isdigit():
            event_id = int(str(row[id_field]).strip())
        preferred = ("message", "description", "provider", "channel",
                     "computer", "level", "task", "keywords", "user",
                     "source")
        summary_parts = []
        for key in preferred:
            field = field_map.get(key)
            if field and str(row.get(field, "")).strip():
                summary_parts.append(f"{field}={str(row[field]).strip()}")
        if not summary_parts:
            summary_parts = [
                f"{field}={str(value).strip()}"
                for field, value in row.items()
                if field and str(value or "").strip()
                and field not in (time_field, id_field)
            ]
        events.append({
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "_sort": stamp,
            "source": name,
            "event_id": event_id,
            "summary": "; ".join(summary_parts)[:500],
        })
    return events


def _parse_text_source(name: str, content: str) -> list[dict]:
    events = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        stamp = _find_timestamp_in_line(stripped)
        if stamp is None:
            continue
        id_match = _EVENT_ID_RE.search(stripped)
        events.append({
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "_sort": stamp,
            "source": name,
            "event_id": int(id_match.group(1)) if id_match else None,
            "summary": stripped[:500],
        })
    return events


def build_timeline(sources: list[dict]) -> dict:
    """Merge log sources into a sorted timeline with merged indicators.

    Each source is a dictionary with ``name``, ``format`` (``text``,
    ``csv`` or ``evtx_csv``) and ``content``. CSV sources may use
    EVTX export columns such as TimeCreated and EventID, or generic
    time/date columns. Events without a parseable timestamp are
    skipped and counted.
    """
    events: list[dict] = []
    ioc_sets: list[dict] = []
    source_summaries = []
    for source in sources or []:
        name = str(source.get("name", "source"))
        fmt = str(source.get("format", "text")).lower()
        content = str(source.get("content", ""))
        if fmt in ("csv", "evtx_csv", "evtx"):
            parsed = _parse_csv_source(name, content)
        else:
            parsed = _parse_text_source(name, content)
        events.extend(parsed)
        ioc_sets.append(extract_iocs(content))
        source_summaries.append({"name": name, "format": fmt,
                                 "events": len(parsed)})
    events.sort(key=lambda e: (e["_sort"], e["source"]))
    for event in events:
        event.pop("_sort", None)
    return {
        "events": events,
        "count": len(events),
        "sources": source_summaries,
        "iocs": _merge_iocs(ioc_sets),
    }


def timeline_markdown(events) -> str:
    """Render timeline events (a list, or a build_timeline result)."""
    if isinstance(events, dict):
        events = events.get("events", [])
    lines = [
        "| Timestamp (UTC) | Source | Event ID | Summary |",
        "| --- | --- | --- | --- |",
    ]
    for event in events or []:
        summary = str(event.get("summary", "")).replace("|", "\\|")
        summary = summary.replace("\r", " ").replace("\n", " ")
        event_id = event.get("event_id")
        lines.append(
            f"| {event.get('timestamp', '')} | {event.get('source', '')} "
            f"| {event_id if event_id is not None else ''} | {summary} |")
    return "\n".join(lines) + "\n"
