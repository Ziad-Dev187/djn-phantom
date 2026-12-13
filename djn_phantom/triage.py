"""Magic Triage: real type, hashes, entropy, strings, embedded files."""
from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from pathlib import Path

MAX_ANALYZE = 32 * 1024 * 1024

MAGICS: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", "forensics"),
    (b"\xff\xd8\xff", "JPEG image", "forensics"),
    (b"GIF87a", "GIF image", "forensics"),
    (b"GIF89a", "GIF image", "forensics"),
    (b"%PDF-", "PDF document", "forensics"),
    (b"PK\x03\x04", "ZIP archive", "misc"),
    (b"\x7fELF", "ELF executable", "reverse"),
    (b"MZ", "PE/Windows executable", "reverse"),
    (b"\x1f\x8b", "GZIP archive", "misc"),
    (b"BZh", "BZIP2 archive", "misc"),
    (b"\xfd7zXZ\x00", "XZ archive", "misc"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "misc"),
    (b"Rar!\x1a\x07", "RAR archive", "misc"),
    (b"SQLite format 3\x00", "SQLite database", "forensics"),
    (b"dex\n", "Android DEX", "mobile"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat", "reverse"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture", "forensics"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture", "forensics"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture", "forensics"),
    (b"RIFF", "RIFF (WAV/WebP/AVI)", "forensics"),
    (b"ID3", "MP3 audio", "forensics"),
    (b"\xff\xfb", "MP3 audio", "forensics"),
    (b"OggS", "Ogg media", "forensics"),
    (b"\x1a\x45\xdf\xa3", "Matroska/WebM", "forensics"),
    (b"-----BEGIN", "PEM key/certificate", "crypto"),
    (b"ssh-rsa", "SSH public key", "crypto"),
    (b"<?xml", "XML document", "misc"),
    (b"{", "JSON/text", "misc"),
]

FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
INTERESTING = ("flag", "password", "passwd", "secret", "token", "api_key", "apikey",
               "private", "admin", "root", "http", "BEGIN", "ssh", "jwt", "bearer",
               "credential", "auth", "key=", "ctf{")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_strings(data: bytes, min_len: int = 4, limit: int = 2000) -> list[str]:
    out: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append(m.group(0).decode("ascii", "ignore"))
        if len(out) >= limit:
            return out
    # UTF-16LE
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        try:
            out.append(m.group(0).decode("utf-16le"))
        except UnicodeDecodeError:
            pass
        if len(out) >= limit:
            break
    return out


def detect_type(data: bytes, filename: str = "") -> tuple[str, str]:
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "MP4/MOV media", "forensics"
    for magic, name, category in MAGICS:
        if data.startswith(magic):
            if name == "ZIP archive":
                return _zip_subtype(data)
            if name == "RIFF (WAV/WebP/AVI)" and len(data) >= 12:
                sub = data[8:12]
                if sub == b"WAVE":
                    return "WAV audio", "forensics"
                if sub == b"WEBP":
                    return "WebP image", "forensics"
            return name, category
    # plain text?
    sample = data[:4096]
    if sample and all(b in b"\t\n\r" or 32 <= b < 127 or b >= 128 for b in sample):
        try:
            sample.decode("utf-8")
            return "Text (UTF-8)", "misc"
        except UnicodeDecodeError:
            pass
    return "Unknown binary", "misc"


def _zip_subtype(data: bytes) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile:
        return "ZIP archive (corrupt?)", "misc"
    if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
        return "Android APK", "mobile"
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return "DOCX document", "forensics"
        if any(n.startswith("xl/") for n in names):
            return "XLSX spreadsheet", "forensics"
        return "Office Open XML", "forensics"
    if "META-INF/MANIFEST.MF" in names:
        return "JAR archive", "reverse"
    return "ZIP archive", "misc"


def embedded_signatures(data: bytes) -> list[dict]:
    found = []
    seen = set()
    for magic, name, _ in MAGICS:
        if len(magic) < 3:
            continue
        start = 1
        while True:
            idx = data.find(magic, start)
            if idx < 0:
                break
            key = (idx, name)
            if key not in seen:
                seen.add(key)
                found.append({"offset": idx, "offset_hex": hex(idx), "type": name})
            start = idx + 1
            if len(found) >= 50:
                return sorted(found, key=lambda x: x["offset"])
    return sorted(found, key=lambda x: x["offset"])


def _suggestions(file_type: str, category: str, ent: float, embedded: list,
                 flags: list) -> list[str]:
    tips = []
    if flags:
        tips.append("Possible flag found in strings - verify it and record it in the flag vault")
    if embedded:
        tips.append("Embedded file signatures found - try binwalk or carve at the listed offsets")
    if ent > 7.5:
        tips.append("Very high entropy: compressed or encrypted - look for keys/passwords or decompress first")
    by_cat = {
        "forensics": "Check metadata (exiftool), strings and embedded files; try stego if it is an image/audio",
        "reverse": "Run strings and checksec, then open it in Ghidra/radare2 and look for the flag comparison",
        "mobile": "Use the APK Autopsy section to shred it fully: manifest, components, secrets, API endpoints",
        "crypto": "Try the Crypto Lab: chained decoding, hash ID, XOR and RSA",
        "misc": "Review interesting strings and URLs; try chained decoding on any odd strings",
    }
    tips.append(by_cat.get(category, by_cat["misc"]))
    if "PCAP" in file_type:
        tips.append("Open the capture in Wireshark/tshark and follow conversations and transferred files")
    if "SQLite" in file_type:
        tips.append("Open the database and list tables and deleted rows")
    return tips


def triage_bytes(data: bytes, filename: str = "") -> dict:
    file_type, category = detect_type(data, filename)
    strings = extract_strings(data)
    joined = "\n".join(strings)
    flags = sorted(set(FLAG_RE.findall(joined)))
    urls = sorted(set(URL_RE.findall(joined)))[:100]
    emails = sorted(set(EMAIL_RE.findall(joined)))[:100]
    ips = sorted({ip for ip in IP_RE.findall(joined)
                  if all(int(o) <= 255 for o in ip.split("."))})[:100]
    interesting = []
    for s in strings:
        low = s.lower()
        if any(k in low for k in INTERESTING) and s not in interesting:
            interesting.append(s[:300])
        if len(interesting) >= 100:
            break
    embedded = embedded_signatures(data)
    ent = round(entropy(data), 4)
    return {
        "filename": filename,
        "size": len(data),
        "type": file_type,
        "suggested_category": category,
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": ent,
        "strings_count": len(strings),
        "interesting_strings": interesting,
        "urls": urls,
        "emails": emails,
        "ips": ips,
        "possible_flags": flags,
        "embedded": embedded,
        "next_steps": _suggestions(file_type, category, ent, embedded, flags),
    }


def triage_file(path: str | Path) -> dict:
    path = Path(path).expanduser()
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    size = path.stat().st_size
    if size <= MAX_ANALYZE:
        return triage_bytes(path.read_bytes(), path.name)
    # large file: full streaming hashes, analysis of the first chunk
    hashes = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    head = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            for h in hashes.values():
                h.update(chunk)
            if len(head) < MAX_ANALYZE:
                head += chunk[: MAX_ANALYZE - len(head)]
    result = triage_bytes(head, path.name)
    result["size"] = size
    result["truncated_analysis"] = True
    for name, h in hashes.items():
        result[name] = h.hexdigest()
    return result


_SECRET_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"), r"\1=***"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA***"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "AIza***"),
]


def redact_secrets(text: str) -> str:
    out = text or ""
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out
