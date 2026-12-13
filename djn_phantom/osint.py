"""OSINT module: query generators and local lookups.

Generators produce text and links for the user to open deliberately.
Nothing is fetched from third-party services automatically; the only
network operation is a DNS resolution the user explicitly requests.
"""
from __future__ import annotations

import re
import socket
import struct
from urllib.parse import quote_plus

_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$", re.I)
_USERNAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")

_USERNAME_SITES = [
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("X", "https://x.com/{u}"),
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}"),
    ("Keybase", "https://keybase.io/{u}"),
    ("TryHackMe", "https://tryhackme.com/p/{u}"),
    ("Hack The Box", "https://app.hackthebox.com/users/{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("Steam", "https://steamcommunity.com/id/{u}"),
]


def google_dorks(target: str) -> list[dict]:
    target = (target or "").strip()
    if not target:
        raise ValueError("A target domain, name or e-mail is required.")
    if "@" in target:
        queries = [f'"{target}"', f'intext:"{target}" -site:example.com',
                   f'"{target}" filetype:pdf OR filetype:xlsx OR filetype:csv']
    elif _DOMAIN.match(target):
        queries = [
            f"site:{target}", f"site:*.{target}",
            f"site:{target} inurl:admin OR inurl:login OR inurl:dashboard",
            f"site:{target} ext:env OR ext:log OR ext:sql OR ext:bak",
            f"site:{target} intext:password OR intext:api_key",
            f"site:{target} intitle:index.of",
            f'"{target}" -site:{target}',
            f"site:pastebin.com \"{target}\"",
            f"site:github.com \"{target}\"",
        ]
    else:
        queries = [f'"{target}"', f'"{target}" site:linkedin.com',
                   f'"{target}" filetype:pdf']
    return [{"query": q,
             "url": "https://www.google.com/search?q=" + quote_plus(q)}
            for q in queries]


def username_links(username: str) -> list[dict]:
    username = (username or "").strip()
    if not _USERNAME.match(username):
        raise ValueError("Invalid username.")
    return [{"site": name, "url": template.format(u=username)}
            for name, template in _USERNAME_SITES]


def reference_links(domain: str) -> list[dict]:
    domain = (domain or "").strip().lower()
    if not _DOMAIN.match(domain):
        raise ValueError("Invalid domain.")
    return [
        {"label": "Certificate Transparency (crt.sh)",
         "url": f"https://crt.sh/?q=%25.{domain}"},
        {"label": "Wayback Machine",
         "url": f"https://web.archive.org/web/*/{domain}/*"},
        {"label": "DNS history (SecurityTrails)",
         "url": f"https://securitytrails.com/domain/{domain}/history/a"},
        {"label": "Shodan host search",
         "url": "https://www.shodan.io/search?query=" + quote_plus(domain)},
    ]


def dns_lookup(hostname: str) -> dict:
    hostname = (hostname or "").strip().lower()
    if not _DOMAIN.match(hostname):
        raise ValueError("Invalid hostname.")
    records = {"hostname": hostname, "a": [], "aaaa": [], "reverse": []}
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed: {exc}") from exc
    for family, _type, _proto, _canon, sockaddr in infos:
        address = sockaddr[0]
        bucket = "aaaa" if family == socket.AF_INET6 else "a"
        if address not in records[bucket]:
            records[bucket].append(address)
    for address in records["a"][:4]:
        try:
            records["reverse"].append(
                {"address": address, "name": socket.gethostbyaddr(address)[0]})
        except OSError:
            pass
    return records


# ---------- EXIF GPS extraction (JPEG APP1 / TIFF) ----------

def _parse_tiff(data: bytes) -> dict | None:
    if len(data) < 8:
        return None
    endian = "<" if data[:2] == b"II" else ">" if data[:2] == b"MM" else None
    if endian is None:
        return None
    def u16(off): return struct.unpack(endian + "H", data[off:off + 2])[0]
    def u32(off): return struct.unpack(endian + "I", data[off:off + 4])[0]
    if u16(2) != 42:
        return None
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
    def read_ifd(offset):
        entries = {}
        if offset + 2 > len(data):
            return entries
        count = u16(offset)
        for i in range(count):
            at = offset + 2 + i * 12
            if at + 12 > len(data):
                break
            tag, typ, num = u16(at), u16(at + 2), u32(at + 4)
            size = type_sizes.get(typ, 1) * num
            value_at = at + 8 if size <= 4 else u32(at + 8)
            entries[tag] = (typ, num, value_at)
        return entries
    def rationals(entry):
        _typ, num, at = entry
        values = []
        for i in range(num):
            num_r, den_r = u32(at + i * 8), u32(at + i * 8 + 4)
            values.append(num_r / den_r if den_r else 0.0)
        return values
    def ascii_value(entry):
        _typ, num, at = entry
        return data[at:at + num].split(b"\x00")[0].decode("ascii", "replace")
    root = read_ifd(u32(4))
    gps_pointer = root.get(0x8825)
    if not gps_pointer:
        return None
    gps = read_ifd(u32(gps_pointer[2]))
    if 2 not in gps or 4 not in gps:
        return None
    lat = rationals(gps[2])
    lon = rationals(gps[4])
    latitude = lat[0] + lat[1] / 60 + lat[2] / 3600
    longitude = lon[0] + lon[1] / 60 + lon[2] / 3600
    if 1 in gps and ascii_value(gps[1]).upper().startswith("S"):
        latitude = -latitude
    if 3 in gps and ascii_value(gps[3]).upper().startswith("W"):
        longitude = -longitude
    return {"latitude": round(latitude, 6), "longitude": round(longitude, 6),
            "map_url": f"https://www.openstreetmap.org/?mlat={latitude:.6f}"
                       f"&mlon={longitude:.6f}#map=15/{latitude:.6f}/{longitude:.6f}"}


def exif_gps(data: bytes) -> dict:
    """Extract GPS coordinates from JPEG EXIF data, if present."""
    if not data or data[:2] != b"\xff\xd8":
        return {"found": False, "reason": "Not a JPEG file."}
    offset = 2
    while offset + 4 <= len(data):
        if data[offset] != 0xFF:
            break
        marker = data[offset + 1]
        length = struct.unpack(">H", data[offset + 2:offset + 4])[0]
        segment = data[offset + 4:offset + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            gps = _parse_tiff(segment[6:])
            if gps:
                return {"found": True, **gps}
            return {"found": False, "reason": "EXIF present without GPS tags."}
        if marker == 0xDA:
            break
        offset += 2 + length
    return {"found": False, "reason": "No EXIF segment found."}
