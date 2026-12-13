"""APK Autopsy: static analysis of an Android package, end to end.

The archive is read in memory only. Nothing is extracted to disk, which
eliminates path-traversal risk from crafted entry names. If the optional
androguard library is installed it is reported as available for deeper
analysis; the built-in parser works without it.
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

from .triage import EMAIL_RE, FLAG_RE, IP_RE, URL_RE, extract_strings, redact_secrets

try:  # optional: pip install androguard (installed by install.sh when requested)
    import androguard  # noqa: F401
    HAS_ANDROGUARD = True
except Exception:
    HAS_ANDROGUARD = False

MAX_ENTRIES = 20000
MAX_READ_PER_FILE = 16 * 1024 * 1024

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.READ_CALL_LOG",
    "android.permission.CALL_PHONE", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.READ_PHONE_STATE", "android.permission.GET_ACCOUNTS",
    "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Firebase URL", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.]{16,}")),
    ("Generic secret assignment",
     re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*[\"']?[A-Za-z0-9_\-\.]{8,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
]

FRAMEWORK_MARKERS = [
    ("Flutter", ("libflutter.so", "flutter_assets")),
    ("React Native", ("libreactnativejni.so", "index.android.bundle", "libhermes.so")),
    ("Unity", ("libunity.so", "libil2cpp.so", "global-metadata.dat")),
    ("Xamarin/.NET", ("libmonodroid.so", "assemblies/")),
    ("Cordova/Ionic", ("assets/www/cordova.js", "assets/www/index.html")),
]


# ---------- binary AndroidManifest.xml (AXML) ----------
def _read_utf8_string(data: bytes, offset: int) -> str:
    # AXML UTF-8 pool: u8/u16 char length, then u8/u16 byte length, then bytes + NUL
    pos = offset
    for _ in range(2):
        first = data[pos]
        pos += 1
        if first & 0x80:
            pos += 1
    end = data.find(b"\x00", pos)
    if end < 0:
        end = len(data)
    return data[pos:end].decode("utf-8", "replace")


def _read_utf16_string(data: bytes, offset: int) -> str:
    length = struct.unpack_from("<H", data, offset)[0]
    pos = offset + 2
    if length & 0x8000:
        length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
        pos += 2
    raw = data[pos:pos + length * 2]
    return raw.decode("utf-16le", "replace")


def parse_axml(data: bytes) -> dict:
    """Parse binary AndroidManifest.xml: string pool plus start-element attributes."""
    result = {"strings": [], "elements": [], "package": "", "permissions": [],
              "components": [], "application": {}, "sdk": {}}
    if len(data) < 8 or struct.unpack_from("<I", data, 0)[0] != 0x00080003:
        raise ValueError("Not a binary AXML document.")
    strings: list[str] = []
    offset = 8
    while offset + 8 <= len(data):
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > len(data) + 8:
            break
        chunk = data[offset:offset + chunk_size]
        if chunk_type == 0x0001:  # string pool
            if len(chunk) >= 28:
                count, _styles, flags, strings_start = struct.unpack_from("<IIII", chunk, 8)
                utf8 = bool(flags & 0x100)
                offsets = [struct.unpack_from("<I", chunk, 28 + 4 * i)[0]
                           for i in range(min(count, 100000))
                           if 28 + 4 * i + 4 <= len(chunk)]
                for rel in offsets:
                    pos = strings_start + rel
                    if pos >= len(chunk):
                        strings.append("")
                        continue
                    try:
                        strings.append(_read_utf8_string(chunk, pos) if utf8
                                       else _read_utf16_string(chunk, pos))
                    except Exception:
                        strings.append("")
        elif chunk_type == 0x0102:  # start element
            try:
                name_idx = struct.unpack_from("<I", chunk, 20)[0]
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", chunk, 24)
                tag = strings[name_idx] if name_idx < len(strings) else f"#{name_idx}"
                attrs: dict[str, str] = {}
                base = 16 + attr_start
                for i in range(attr_count):
                    aoff = base + i * attr_size
                    if aoff + 20 > len(chunk):
                        break
                    _ns, aname_idx, raw_idx = struct.unpack_from("<III", chunk, aoff)
                    _vsize, _res0, data_type, value = struct.unpack_from("<HBBI", chunk, aoff + 12)
                    aname = strings[aname_idx] if aname_idx < len(strings) else f"#{aname_idx}"
                    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                        aval = strings[raw_idx]
                    elif data_type == 0x03 and value < len(strings):  # string
                        aval = strings[value]
                    elif data_type == 0x12:  # boolean
                        aval = "true" if value else "false"
                    elif data_type in (0x10, 0x11):  # int / hex int
                        aval = str(value)
                    else:
                        aval = f"@{value:#x}"
                    attrs[aname] = aval
                result["elements"].append({"tag": tag, "attrs": attrs})
            except Exception:
                pass
        offset += chunk_size if chunk_size else 8
    result["strings"] = strings
    _summarize_manifest(result)
    return result


def _summarize_manifest(result: dict) -> None:
    permissions, components = [], []
    for el in result["elements"]:
        tag, attrs = el["tag"], el["attrs"]
        if tag == "manifest":
            result["package"] = attrs.get("package", "")
            result["version_name"] = attrs.get("versionName", "")
            result["version_code"] = attrs.get("versionCode", "")
        elif tag == "uses-sdk":
            result["sdk"] = {"min": attrs.get("minSdkVersion", ""),
                             "target": attrs.get("targetSdkVersion", "")}
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            if attrs.get("name"):
                permissions.append(attrs["name"])
        elif tag == "application":
            result["application"] = {
                "debuggable": attrs.get("debuggable", ""),
                "allow_backup": attrs.get("allowBackup", ""),
                "uses_cleartext_traffic": attrs.get("usesCleartextTraffic", ""),
                "name": attrs.get("name", ""),
            }
        elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            components.append({
                "type": tag,
                "name": attrs.get("name", ""),
                "exported": attrs.get("exported", ""),
                "permission": attrs.get("permission", ""),
                "authorities": attrs.get("authorities", ""),
            })
    # Fallback: permissions present in the string pool even if elements were missed
    for s in result["strings"]:
        if s.startswith("android.permission.") and s not in permissions:
            permissions.append(s)
    result["permissions"] = sorted(set(permissions))
    result["components"] = components


def parse_plain_manifest(data: bytes) -> dict:
    """Parse a text AndroidManifest.xml (apktool output or test fixtures)."""
    result = {"strings": [], "elements": [], "package": "", "permissions": [],
              "components": [], "application": {}, "sdk": {}}
    root = ET.fromstring(data)
    ns = "{http://schemas.android.com/apk/res/android}"

    def clean(attrs):
        return {k.replace(ns, ""): v for k, v in attrs.items()}

    for el in root.iter():
        tag = el.tag.split("}")[-1]
        result["elements"].append({"tag": tag, "attrs": clean(el.attrib)})
    _summarize_manifest(result)
    return result


def _detect_framework(names: list[str]) -> str:
    joined = "\n".join(names)
    for framework, markers in FRAMEWORK_MARKERS:
        if any(marker in joined for marker in markers):
            return framework
    return "Native (Java/Kotlin)"


def analyze_apk_bytes(data: bytes, filename: str = "") -> dict:
    if not data:
        raise ValueError("Empty file.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Not a valid APK/ZIP archive.") from exc
    infos = zf.infolist()[:MAX_ENTRIES]
    names = [i.filename for i in infos]
    inventory = [{"name": i.filename, "size": i.file_size,
                  "compressed_size": i.compress_size} for i in infos]
    dex_files = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
    native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    architectures = sorted({n.split("/")[1] for n in native_libs if n.count("/") >= 2})
    certificates = [n for n in names if n.startswith("META-INF/")
                    and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF"))]
    assets = [n for n in names if n.startswith("assets/")]
    has_resources = "resources.arsc" in names

    manifest = None
    manifest_error = ""
    if "AndroidManifest.xml" in names:
        raw = zf.read("AndroidManifest.xml")[:MAX_READ_PER_FILE]
        try:
            manifest = parse_axml(raw)
        except Exception:
            try:
                manifest = parse_plain_manifest(raw)
            except Exception as exc:
                manifest_error = f"Manifest could not be parsed: {exc}"
    else:
        manifest_error = "AndroidManifest.xml not found in archive."

    # Strings from DEX, resources and text-like assets
    all_strings: list[str] = []
    scanned = []
    for name in names:
        if (name.endswith(".dex") or name == "resources.arsc"
                or (name.startswith("assets/") and name.rsplit(".", 1)[-1].lower()
                    in ("json", "xml", "txt", "js", "html", "properties", "bundle"))):
            try:
                blob = zf.read(name)[:MAX_READ_PER_FILE]
            except Exception:
                continue
            scanned.append(name)
            all_strings.extend(extract_strings(blob, min_len=5, limit=4000))
    joined = "\n".join(all_strings)
    urls = sorted(set(URL_RE.findall(joined)))[:200]
    emails = sorted(set(EMAIL_RE.findall(joined)))[:100]
    ips = sorted({ip for ip in IP_RE.findall(joined)
                  if all(int(o) <= 255 for o in ip.split("."))})[:100]
    flags = sorted(set(FLAG_RE.findall(joined)))
    secrets_found = []
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.findall(joined)[:20]:
            value = match if isinstance(match, str) else match[0]
            secrets_found.append({"type": label, "value": str(value)[:160]})
    # Deduplicate secrets
    seen = set()
    unique_secrets = []
    for s in secrets_found:
        key = (s["type"], s["value"])
        if key not in seen:
            seen.add(key)
            unique_secrets.append(s)

    findings = []
    if manifest:
        app = manifest.get("application", {})
        if app.get("debuggable") == "true":
            findings.append({"severity": "high", "title": "Application is debuggable",
                             "detail": "android:debuggable=true permits runtime inspection."})
        if app.get("allow_backup") == "true":
            findings.append({"severity": "medium", "title": "Backup allowed",
                             "detail": "android:allowBackup=true may expose app data via adb backup."})
        if app.get("uses_cleartext_traffic") == "true":
            findings.append({"severity": "medium", "title": "Cleartext traffic allowed",
                             "detail": "android:usesCleartextTraffic=true permits HTTP traffic."})
        for comp in manifest.get("components", []):
            if comp["exported"] == "true" and not comp["permission"]:
                findings.append({"severity": "medium",
                                 "title": f"Exported {comp['type']} without permission",
                                 "detail": comp["name"]})
        dangerous = [p for p in manifest.get("permissions", []) if p in DANGEROUS_PERMISSIONS]
        if dangerous:
            findings.append({"severity": "info", "title": "Dangerous permissions requested",
                             "detail": ", ".join(dangerous)})
    if unique_secrets:
        findings.append({"severity": "high", "title": "Possible embedded secrets",
                         "detail": f"{len(unique_secrets)} candidate(s) found in strings."})
    http_urls = [u for u in urls if u.startswith("http://")]
    if http_urls:
        findings.append({"severity": "low", "title": "Cleartext HTTP endpoints in strings",
                         "detail": f"{len(http_urls)} HTTP URL(s) found."})
    if certificates and any("DEBUG" in c.upper() for c in certificates):
        findings.append({"severity": "medium", "title": "Debug signing certificate",
                         "detail": ", ".join(certificates)})

    return {
        "filename": filename,
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "framework": _detect_framework(names),
        "file_count": len(names),
        "inventory": inventory,
        "dex_files": dex_files,
        "native_libraries": native_libs,
        "architectures": architectures,
        "certificates": certificates,
        "assets_count": len(assets),
        "has_resources_arsc": has_resources,
        "manifest": manifest,
        "manifest_error": manifest_error,
        "strings_scanned_files": scanned,
        "urls": urls,
        "emails": emails,
        "ips": ips,
        "possible_flags": flags,
        "secrets": unique_secrets,
        "findings": findings,
        "androguard_available": HAS_ANDROGUARD,
        "next_steps": [
            "Decompile with jadx and review exported components and API calls.",
            "Inspect network security configuration and certificate pinning.",
            "Run dynamically in an emulator with Frida hooks for crypto and SSL pinning.",
            "Review embedded secrets and rotate any that are live.",
        ],
    }


def analyze_apk_file(path: str | Path) -> dict:
    path = Path(path).expanduser()
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    return analyze_apk_bytes(path.read_bytes(), path.name)


def report_markdown(analysis: dict, redact: bool = False) -> str:
    a = analysis
    lines = [
        f"# APK Autopsy Report: {a.get('filename') or 'unknown.apk'}",
        "",
        "## Identity",
        f"- Size: {a['size']} bytes",
        f"- MD5: `{a['md5']}`",
        f"- SHA-1: `{a['sha1']}`",
        f"- SHA-256: `{a['sha256']}`",
        f"- Framework: {a['framework']}",
        f"- Files in archive: {a['file_count']}",
        f"- DEX files: {', '.join(a['dex_files']) or 'none'}",
        f"- Native architectures: {', '.join(a['architectures']) or 'none'}",
        f"- Signing files: {', '.join(a['certificates']) or 'none'}",
        "",
    ]
    manifest = a.get("manifest")
    if manifest:
        lines += [
            "## Manifest",
            f"- Package: `{manifest.get('package') or 'unknown'}`",
            f"- Version: {manifest.get('version_name', '')} ({manifest.get('version_code', '')})",
            f"- SDK min/target: {manifest.get('sdk', {}).get('min', '?')}/"
            f"{manifest.get('sdk', {}).get('target', '?')}",
            "",
            "### Permissions",
        ]
        lines += [f"- `{p}`" for p in manifest.get("permissions", [])] or ["- None found."]
        lines += ["", "### Components"]
        for comp in manifest.get("components", []):
            lines.append(f"- {comp['type']}: `{comp['name']}` "
                         f"(exported={comp['exported'] or 'default'}"
                         f"{', permission=' + comp['permission'] if comp['permission'] else ''})")
        if not manifest.get("components"):
            lines.append("- None parsed.")
        lines.append("")
    elif a.get("manifest_error"):
        lines += ["## Manifest", f"- {a['manifest_error']}", ""]

    lines += ["## Findings"]
    for f in a.get("findings", []):
        lines.append(f"- [{f['severity'].upper()}] {f['title']}: {f['detail']}")
    if not a.get("findings"):
        lines.append("- No findings from static checks.")
    lines += ["", "## URLs"]
    lines += [f"- {u}" for u in a.get("urls", [])] or ["- None found."]
    lines += ["", "## Possible secrets"]
    for s in a.get("secrets", []):
        value = "***redacted***" if redact else s["value"]
        lines.append(f"- {s['type']}: `{value}`")
    if not a.get("secrets"):
        lines.append("- None found.")
    lines += ["", "## Possible flags"]
    lines += [f"- `{f}`" for f in a.get("possible_flags", [])] or ["- None found."]
    lines += ["", "## Recommended next steps"]
    lines += [f"- {step}" for step in a.get("next_steps", [])]
    lines.append("")
    report = "\n".join(lines)
    return redact_secrets(report) if redact else report
