"""IPA Autopsy: static analysis of an iOS application package.

The archive is read in memory only; nothing is ever extracted to disk,
which eliminates path-traversal risk from crafted entry names. The
parser is deliberately defensive: entry counts, per-file reads and the
total scanned volume are all capped so a crafted archive (for example a
zip bomb) cannot exhaust memory, encrypted entries are skipped, and
every structure (property lists, the provisioning profile, Mach-O load
commands and the code-signature superblob) is parsed with explicit
bounds checks.

Coverage:

- ``Payload/<App>.app/Info.plist`` in XML or binary form (``plistlib``),
  including bundle identity, URL schemes, App Transport Security,
  background modes and privacy usage descriptions.
- Entitlements from ``embedded.mobileprovision`` (the XML property list
  embedded in the CMS blob), from a standalone ``.entitlements`` file,
  and from the Mach-O code signature when present.
- Embedded frameworks, dynamic libraries and app extensions.
- Basic Mach-O inspection for thin and fat binaries: magic,
  architecture, file type, load commands, linked dylibs, rpaths, UUID,
  PIE and FairPlay encryption state, build version, and strings.
- URL, e-mail, IP, flag and embedded-secret candidates in strings, with
  formal findings in the same shape as the APK analyser.
"""
from __future__ import annotations

import hashlib
import io
import plistlib
import re
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .triage import EMAIL_RE, FLAG_RE, IP_RE, URL_RE, extract_strings, redact_secrets

MAX_INPUT = 512 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_READ_PER_FILE = 32 * 1024 * 1024
MAX_EXECUTABLE_READ = 64 * 1024 * 1024
MAX_TOTAL_SCANNED = 192 * 1024 * 1024
MAX_INVENTORY = 5000
MAX_FAT_SLICES = 8
MAX_LOAD_COMMANDS = 512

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

_TEXT_SUFFIXES = (".json", ".js", ".html", ".htm", ".txt", ".xml", ".plist",
                  ".strings", ".properties", ".yaml", ".yml", ".css")

# Mach-O magics, keyed by the first four bytes of the file.
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": ("MH_MAGIC", ">", False),
    b"\xce\xfa\xed\xfe": ("MH_CIGAM", "<", False),
    b"\xfe\xed\xfa\xcf": ("MH_MAGIC_64", ">", True),
    b"\xcf\xfa\xed\xfe": ("MH_CIGAM_64", "<", True),
    b"\xca\xfe\xba\xbe": ("FAT_MAGIC", ">", None),
    b"\xbe\xba\xfe\xca": ("FAT_CIGAM", "<", None),
    b"\xca\xfe\xba\xbf": ("FAT_MAGIC_64", ">", None),
    b"\xbf\xba\xfe\xca": ("FAT_CIGAM_64", "<", None),
}

_CPU_TYPES = {
    7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 9: "armv7", 18: "ppc", 0x01000012: "ppc64",
}
_ARM_SUBTYPES = {6: "armv6", 9: "armv7", 11: "armv7s", 12: "armv7k",
                 14: "armv8", 15: "armv8m"}
_ARM64_SUBTYPES = {0: "arm64", 1: "arm64v8", 2: "arm64e"}
_FILE_TYPES = {
    1: "object", 2: "executable", 3: "fixed VM shared library",
    4: "core", 5: "preload", 6: "dynamic library", 7: "dynamic linker",
    8: "bundle", 9: "dSYM companion", 10: "kext bundle",
}
_LOAD_COMMANDS = {
    0x01: "LC_SEGMENT", 0x02: "LC_SYMTAB", 0x0B: "LC_DYSYMTAB",
    0x0C: "LC_LOAD_DYLIB", 0x0D: "LC_ID_DYLIB", 0x0E: "LC_LOAD_DYLINKER",
    0x0F: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB",
    0x18: "LC_LOAD_WEAK_DYLIB", 0x80000018: "LC_LOAD_WEAK_DYLIB",
    0x19: "LC_SEGMENT_64", 0x1A: "LC_ROUTINES_64", 0x1B: "LC_UUID",
    0x1C: "LC_RPATH", 0x8000001C: "LC_RPATH", 0x1D: "LC_CODE_SIGNATURE",
    0x1E: "LC_SEGMENT_SPLIT_INFO", 0x1F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB", 0x21: "LC_ENCRYPTION_INFO",
    0x22: "LC_DYLD_INFO", 0x80000022: "LC_DYLD_INFO_ONLY",
    0x80000023: "LC_LOAD_UPWARD_DYLIB", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS",
    0x27: "LC_DYLD_ENVIRONMENT", 0x28: "LC_MAIN", 0x80000028: "LC_MAIN",
    0x29: "LC_DATA_IN_CODE", 0x2A: "LC_SOURCE_VERSION",
    0x2B: "LC_DYLIB_CODE_SIGN_DRS", 0x2C: "LC_ENCRYPTION_INFO_64",
    0x2D: "LC_LINKER_OPTION", 0x2E: "LC_LINKER_OPTIMIZATION_HINT",
    0x2F: "LC_VERSION_MIN_TVOS", 0x30: "LC_VERSION_MIN_WATCHOS",
    0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION",
    0x33: "LC_DYLD_EXPORTS_TRIE", 0x80000033: "LC_DYLD_EXPORTS_TRIE",
    0x34: "LC_DYLD_CHAINED_FIXUPS", 0x80000034: "LC_DYLD_CHAINED_FIXUPS",
    0x35: "LC_FILESET_ENTRY", 0x80000035: "LC_FILESET_ENTRY",
}
_DYLIB_COMMANDS = {0x0C, 0x0D, 0x18, 0x80000018, 0x1F, 0x20, 0x80000023}
_PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
              6: "Mac Catalyst", 7: "iOS Simulator", 8: "tvOS Simulator",
              9: "watchOS Simulator", 10: "DriverKit"}
_HEADER_FLAGS = {
    0x00000001: "MH_NOUNDEFS", 0x00000004: "MH_DYLDLINK",
    0x00000080: "MH_TWOLEVEL", 0x00000100: "MH_FORCE_FLAT",
    0x00200000: "MH_PIE", 0x01000000: "MH_HAS_TLV_DESCRIPTORS",
    0x02000000: "MH_NO_HEAP_EXECUTION", 0x80000000: "MH_DYLIB_IN_CACHE",
}
# Code-signature superblob constants (always big-endian on disk).
_CSMAGIC_SUPERBLOB = 0xFADE0CC0
_CSMAGIC_ENTITLEMENTS = 0xFADE7171
_CSSLOT_ENTITLEMENTS = 5


def _json_safe(value, depth: int = 0):
    """Convert a plist value into a bounded, JSON-serialisable value."""
    if depth > 8:
        return "<nested value omitted>"
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1)
                for k, v in list(value.items())[:200]}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v, depth + 1) for v in list(value)[:200]]
    if isinstance(value, (set, frozenset)):
        return [_json_safe(v, depth + 1) for v in sorted(value, key=str)[:200]]
    if isinstance(value, bytes):
        return {"bytes_hex": value[:64].hex(), "bytes_length": len(value)}
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() \
            if value.tzinfo else value.isoformat()
    if isinstance(value, str):
        return value[:2000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:2000]


def _parse_plist(raw: bytes) -> dict:
    parsed = plistlib.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Property list root is not a dictionary.")
    return parsed


def _extract_embedded_plist(raw: bytes) -> dict | None:
    """Extract the XML plist embedded in a provisioning profile (CMS)."""
    start = raw.find(b"<?xml")
    if start < 0:
        start = raw.find(b"<plist")
    if start < 0:
        return None
    end = raw.find(b"</plist>", start)
    if end < 0:
        return None
    try:
        return _parse_plist(raw[start:end + len(b"</plist>")])
    except Exception:
        return None


def _architecture(cputype: int, cpusubtype: int) -> str:
    subtype = cpusubtype & 0x00FFFFFF  # strip capability bits
    if cputype == 0x0100000C:
        return _ARM64_SUBTYPES.get(subtype, "arm64")
    if cputype == 12:
        return _ARM_SUBTYPES.get(subtype, "arm")
    return _CPU_TYPES.get(cputype, f"cpu-{cputype:#x}")


def _version_string(value: int) -> str:
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _command_string(chunk: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(chunk):
        return ""
    end = chunk.find(b"\x00", offset)
    if end < 0:
        end = len(chunk)
    return chunk[offset:end].decode("utf-8", "replace")[:1024]


def _entitlements_from_code_signature(data: bytes, offset: int,
                                      size: int) -> dict | None:
    """Read the entitlements slot of a code-signature superblob."""
    if offset <= 0 or size < 12 or offset + 12 > len(data):
        return None
    blob = data[offset:offset + size]
    try:
        magic, _length, count = struct.unpack_from(">III", blob, 0)
    except struct.error:
        return None
    if magic != _CSMAGIC_SUPERBLOB or count > 64:
        return None
    for index in range(count):
        entry = 12 + index * 8
        if entry + 8 > len(blob):
            break
        slot_type, slot_offset = struct.unpack_from(">II", blob, entry)
        if slot_type != _CSSLOT_ENTITLEMENTS:
            continue
        if slot_offset + 8 > len(blob):
            return None
        slot_magic, slot_length = struct.unpack_from(">II", blob, slot_offset)
        if slot_magic != _CSMAGIC_ENTITLEMENTS or slot_length < 8:
            return None
        xml = blob[slot_offset + 8:slot_offset + slot_length]
        try:
            return _parse_plist(xml)
        except Exception:
            return _extract_embedded_plist(xml)
    return None


def parse_macho(data: bytes) -> dict:
    """Parse a thin or fat Mach-O binary (headers and load commands).

    Returns a dictionary describing every slice. Raises ``ValueError``
    when the data does not start with a recognised Mach-O magic.
    """
    if len(data) < 4 or data[:4] not in _MACHO_MAGICS:
        raise ValueError("Not a Mach-O binary (unrecognised magic).")
    magic_name, endian, is64 = _MACHO_MAGICS[data[:4]]
    result: dict = {"magic": magic_name, "fat": is64 is None, "slices": []}
    if is64 is not None:
        result["slices"].append(_parse_macho_slice(data, 0, len(data)))
        return result
    # Fat binary: header and architecture records follow the fat endian.
    if len(data) < 8:
        raise ValueError("Truncated fat Mach-O header.")
    count = struct.unpack_from(endian + "I", data, 4)[0]
    if count == 0 or count > MAX_FAT_SLICES:
        raise ValueError(f"Implausible fat Mach-O slice count: {count}.")
    fat64 = magic_name.endswith("_64")
    record = 32 if fat64 else 20
    for index in range(count):
        pos = 8 + index * record
        if pos + record > len(data):
            raise ValueError("Truncated fat Mach-O architecture table.")
        if fat64:
            cputype, cpusubtype, offset, size, _align, _res = \
                struct.unpack_from(endian + "IIQQII", data, pos)
        else:
            cputype, cpusubtype, offset, size, _align = \
                struct.unpack_from(endian + "IIIII", data, pos)
        if offset >= len(data) or size == 0:
            raise ValueError("Fat Mach-O slice lies outside the file.")
        size = min(size, len(data) - offset)
        slice_info = _parse_macho_slice(data[offset:offset + size], offset, size)
        # The fat table is authoritative for the slice identity.
        slice_info["architecture"] = _architecture(cputype, cpusubtype)
        result["slices"].append(slice_info)
    return result


def _parse_macho_slice(data: bytes, file_offset: int, size: int) -> dict:
    if len(data) < 4 or data[:4] not in _MACHO_MAGICS:
        raise ValueError("Mach-O slice does not start with a Mach-O magic.")
    magic_name, endian, is64 = _MACHO_MAGICS[data[:4]]
    if is64 is None:
        raise ValueError("Nested fat Mach-O binaries are not supported.")
    header_size = 32 if is64 else 28
    if len(data) < header_size:
        raise ValueError("Truncated Mach-O header.")
    fields = struct.unpack_from(endian + "IIIIIII", data, 0)
    _magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = fields
    if ncmds > MAX_LOAD_COMMANDS:
        raise ValueError(f"Implausible Mach-O load command count: {ncmds}.")
    info: dict = {
        "magic": magic_name,
        "offset": file_offset,
        "size": size,
        "architecture": _architecture(cputype, cpusubtype),
        "cpu_type": cputype,
        "cpu_subtype": cpusubtype & 0x00FFFFFF,
        "file_type": _FILE_TYPES.get(filetype, f"type-{filetype}"),
        "flags": flags,
        "flag_names": [name for bit, name in sorted(_HEADER_FLAGS.items())
                       if flags & bit],
        "pie": bool(flags & 0x00200000),
        "load_commands": [],
        "dylibs": [],
        "rpaths": [],
        "uuid": "",
        "encrypted": None,
        "crypt_id": None,
        "platform": "",
        "minimum_os": "",
        "sdk_version": "",
        "entitlements": None,
    }
    commands_end = min(len(data), header_size + sizeofcmds)
    pos = header_size
    for _ in range(ncmds):
        if pos + 8 > commands_end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        chunk = data[pos:pos + cmdsize]
        name = _LOAD_COMMANDS.get(cmd, f"LC_{cmd:#x}")
        info["load_commands"].append({"command": name, "cmd": cmd,
                                      "size": cmdsize})
        try:
            if cmd in _DYLIB_COMMANDS and cmdsize >= 24:
                name_offset = struct.unpack_from(endian + "I", chunk, 8)[0]
                library = _command_string(chunk, name_offset)
                if library:
                    if cmd == 0x0D:
                        info["install_name"] = library
                    else:
                        info["dylibs"].append(library)
            elif cmd == 0x1B and cmdsize >= 24:  # LC_UUID
                raw_uuid = chunk[8:24]
                info["uuid"] = "-".join((
                    raw_uuid[0:4].hex(), raw_uuid[4:6].hex(),
                    raw_uuid[6:8].hex(), raw_uuid[8:10].hex(),
                    raw_uuid[10:16].hex())).upper()
            elif cmd in (0x1C, 0x8000001C) and cmdsize >= 12:  # LC_RPATH
                path_offset = struct.unpack_from(endian + "I", chunk, 8)[0]
                rpath = _command_string(chunk, path_offset)
                if rpath:
                    info["rpaths"].append(rpath)
            elif cmd in (0x21, 0x2C) and cmdsize >= 20:  # encryption info
                _off, _sz, crypt_id = struct.unpack_from(
                    endian + "III", chunk, 8)
                info["crypt_id"] = crypt_id
                info["encrypted"] = crypt_id != 0
            elif cmd == 0x32 and cmdsize >= 24:  # LC_BUILD_VERSION
                platform, minos, sdk = struct.unpack_from(
                    endian + "III", chunk, 8)
                info["platform"] = _PLATFORMS.get(platform, f"platform-{platform}")
                info["minimum_os"] = _version_string(minos)
                info["sdk_version"] = _version_string(sdk)
            elif cmd in (0x24, 0x25, 0x2F, 0x30) and cmdsize >= 16:
                version, sdk = struct.unpack_from(endian + "II", chunk, 8)
                info["minimum_os"] = _version_string(version)
                info["sdk_version"] = _version_string(sdk)
                info["platform"] = {0x24: "macOS", 0x25: "iOS",
                                    0x2F: "tvOS", 0x30: "watchOS"}[cmd]
            elif cmd == 0x1D and cmdsize >= 16:  # LC_CODE_SIGNATURE
                sig_offset, sig_size = struct.unpack_from(
                    endian + "II", chunk, 8)
                entitlements = _entitlements_from_code_signature(
                    data, sig_offset, sig_size)
                if entitlements is not None:
                    info["entitlements"] = _json_safe(entitlements)
        except (struct.error, IndexError):
            pass
        pos += cmdsize
    return info


def _read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                cap: int) -> bytes | None:
    """Read one archive entry in memory, bounded by ``cap`` bytes."""
    if info.flag_bits & 0x1:  # encrypted entry: never attempt to read
        return None
    if info.is_dir():
        return b""
    try:
        with zf.open(info, "r") as handle:
            return handle.read(cap + 1)[:cap]
    except Exception:
        return None


def _url_schemes(info_plist: dict) -> list[str]:
    schemes: list[str] = []
    for entry in info_plist.get("CFBundleURLTypes") or []:
        if isinstance(entry, dict):
            for scheme in entry.get("CFBundleURLSchemes") or []:
                if isinstance(scheme, str) and scheme not in schemes:
                    schemes.append(scheme)
    return schemes


def _ats_summary(info_plist: dict) -> dict:
    ats = info_plist.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return {"present": False, "allows_arbitrary_loads": False,
                "allows_arbitrary_loads_in_web_content": False,
                "exception_domains": []}
    exceptions = []
    domains = ats.get("NSExceptionDomains")
    if isinstance(domains, dict):
        for domain, rules in domains.items():
            insecure = isinstance(rules, dict) and bool(
                rules.get("NSExceptionAllowsInsecureHTTPLoads")
                or rules.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads"))
            exceptions.append({"domain": str(domain),
                               "allows_insecure_http": insecure})
    return {
        "present": True,
        "allows_arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")),
        "allows_arbitrary_loads_in_web_content": bool(
            ats.get("NSAllowsArbitraryLoadsInWebContent")),
        "exception_domains": exceptions,
    }


def _provisioning_summary(profile: dict | None) -> dict | None:
    if not profile:
        return None
    entitlements = profile.get("Entitlements")
    devices = profile.get("ProvisionedDevices")
    expires = profile.get("ExpirationDate")
    return {
        "name": str(profile.get("Name") or ""),
        "team_name": str(profile.get("TeamName") or ""),
        "team_identifier": _json_safe(profile.get("TeamIdentifier") or []),
        "app_id_name": str(profile.get("AppIDName") or ""),
        "creation_date": _json_safe(profile.get("CreationDate")),
        "expiration_date": _json_safe(expires),
        "expired": bool(isinstance(expires, datetime)
                        and expires.replace(tzinfo=timezone.utc)
                        < datetime.now(timezone.utc)),
        "provisioned_device_count": len(devices) if isinstance(devices, list) else 0,
        "provisions_all_devices": bool(profile.get("ProvisionsAllDevices")),
        "entitlements": _json_safe(entitlements) if isinstance(entitlements, dict) else {},
    }


def analyze_ipa_bytes(data: bytes, filename: str = "") -> dict:
    """Analyse an IPA package held in memory. Nothing is extracted."""
    if not data:
        raise ValueError("Empty file.")
    if len(data) > MAX_INPUT:
        raise ValueError("IPA exceeds the maximum analysable size.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Not a valid IPA/ZIP archive.") from exc

    infos = zf.infolist()[:MAX_ENTRIES]
    names = [i.filename for i in infos]
    by_name = {i.filename: i for i in infos}
    inventory = [{"name": i.filename, "size": i.file_size,
                  "compressed_size": i.compress_size}
                 for i in infos[:MAX_INVENTORY]]

    app_bundles = sorted({m.group(1) for name in names
                          for m in [re.match(r"(Payload/[^/]+\.app)/", name)]
                          if m})
    app_bundle = app_bundles[0] if app_bundles else None
    prefix = (app_bundle + "/") if app_bundle else ""

    info_plist: dict = {}
    plist_error = ""
    if app_bundle and prefix + "Info.plist" in by_name:
        raw = _read_entry(zf, by_name[prefix + "Info.plist"],
                          MAX_READ_PER_FILE)
        if raw is None:
            plist_error = "Info.plist could not be read."
        else:
            try:
                info_plist = _parse_plist(raw)
            except Exception as exc:
                plist_error = f"Info.plist could not be parsed: {exc}"
    elif app_bundle:
        plist_error = "Info.plist not found in the application bundle."
    else:
        plist_error = "No Payload/<App>.app bundle found in the archive."

    executable_name = str(info_plist.get("CFBundleExecutable") or "")
    if not executable_name and app_bundle:
        executable_name = app_bundle.rsplit("/", 1)[-1][:-len(".app")]
    executable_path = prefix + executable_name if executable_name else ""

    frameworks = sorted({m.group(1) for name in names if prefix
                         for m in [re.match(
                             re.escape(prefix) + r"Frameworks/([^/]+\.framework)/",
                             name)] if m})
    extensions = sorted({m.group(1) for name in names if prefix
                         for m in [re.match(
                             re.escape(prefix) + r"PlugIns/([^/]+\.appex)/",
                             name)] if m})
    dylib_files = sorted(name for name in names
                         if name.endswith(".dylib") and prefix
                         and name.startswith(prefix))

    # Entitlements and provisioning profile.
    provisioning = None
    entitlements: dict = {}
    entitlements_source = ""
    profile_path = prefix + "embedded.mobileprovision"
    if profile_path in by_name:
        raw = _read_entry(zf, by_name[profile_path], MAX_READ_PER_FILE)
        if raw:
            provisioning = _provisioning_summary(_extract_embedded_plist(raw))
            if provisioning and provisioning["entitlements"]:
                entitlements = provisioning["entitlements"]
                entitlements_source = "embedded.mobileprovision"
    if not entitlements:
        for name in names:
            if name.endswith(".entitlements"):
                raw = _read_entry(zf, by_name[name], MAX_READ_PER_FILE)
                if raw:
                    try:
                        entitlements = _json_safe(_parse_plist(raw))
                        entitlements_source = name
                        break
                    except Exception:
                        continue

    # Mach-O inspection of the main executable.
    macho: dict | None = None
    macho_error = ""
    executable_bytes = b""
    if executable_path in by_name:
        executable_bytes = _read_entry(
            zf, by_name[executable_path], MAX_EXECUTABLE_READ) or b""
        if executable_bytes:
            try:
                macho = parse_macho(executable_bytes)
            except ValueError as exc:
                macho_error = str(exc)
        else:
            macho_error = "Executable could not be read."
    elif app_bundle:
        macho_error = f"Executable '{executable_name}' not found in the bundle."

    if not entitlements and macho:
        for slice_info in macho["slices"]:
            if slice_info.get("entitlements"):
                entitlements = slice_info["entitlements"]
                entitlements_source = "Mach-O code signature"
                break

    # Strings from the executable and text-like bundle resources.
    all_strings: list[str] = []
    scanned: list[str] = []
    total_scanned = 0
    if executable_bytes:
        scanned.append(executable_path)
        total_scanned += len(executable_bytes)
        all_strings.extend(extract_strings(executable_bytes, min_len=5,
                                           limit=20000))
    for name in names:
        if total_scanned >= MAX_TOTAL_SCANNED:
            break
        if name == executable_path or not name.lower().endswith(_TEXT_SUFFIXES):
            continue
        info = by_name[name]
        if info.file_size > MAX_READ_PER_FILE:
            continue
        raw = _read_entry(zf, info, MAX_READ_PER_FILE)
        if not raw:
            continue
        scanned.append(name)
        total_scanned += len(raw)
        all_strings.extend(extract_strings(raw, min_len=5, limit=4000))
        # Binary plists hide values from plain strings; surface them.
        if name.lower().endswith(".plist"):
            try:
                parsed = _parse_plist(raw)
            except Exception:
                parsed = None
            if parsed:
                def collect(value):
                    if isinstance(value, dict):
                        for item in value.values():
                            collect(item)
                    elif isinstance(value, list):
                        for item in value:
                            collect(item)
                    elif isinstance(value, str):
                        all_strings.append(value)
                collect(parsed)

    joined = "\n".join(all_strings)
    urls = sorted(set(URL_RE.findall(joined)))[:200]
    emails = sorted(set(EMAIL_RE.findall(joined)))[:100]
    ips = sorted({ip for ip in IP_RE.findall(joined)
                  if all(int(o) <= 255 for o in ip.split("."))})[:100]
    flags = sorted(set(FLAG_RE.findall(joined)))
    secrets_found = []
    seen_secrets = set()
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.findall(joined)[:20]:
            value = match if isinstance(match, str) else match[0]
            key = (label, str(value)[:160])
            if key not in seen_secrets:
                seen_secrets.add(key)
                secrets_found.append({"type": label, "value": key[1]})

    schemes = _url_schemes(info_plist)
    ats = _ats_summary(info_plist)
    usage_descriptions = {
        key: str(value)[:500] for key, value in info_plist.items()
        if key.startswith("NS") and key.endswith("UsageDescription")
        and isinstance(value, str)
    }
    background_modes = [str(m) for m in
                        (info_plist.get("UIBackgroundModes") or [])]
    queries_schemes = [str(s) for s in
                       (info_plist.get("LSApplicationQueriesSchemes") or [])]

    findings: list[dict] = []

    def add(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title,
                         "detail": detail})

    if not app_bundle:
        add("medium", "No application bundle found",
            "The archive contains no Payload/<App>.app bundle; it may not "
            "be an IPA package.")
    if plist_error and app_bundle:
        add("low", "Info.plist problem", plist_error)
    if ats["allows_arbitrary_loads"]:
        add("medium", "App Transport Security disabled",
            "NSAllowsArbitraryLoads=true permits cleartext HTTP traffic "
            "to any host (cleartext transmission).")
    if ats["allows_arbitrary_loads_in_web_content"]:
        add("low", "ATS relaxed for web content",
            "NSAllowsArbitraryLoadsInWebContent=true permits cleartext "
            "loads inside web views.")
    insecure_domains = [e["domain"] for e in ats["exception_domains"]
                        if e["allows_insecure_http"]]
    if insecure_domains:
        add("low", "ATS exception domains allow insecure HTTP",
            ", ".join(insecure_domains))
    if entitlements.get("get-task-allow") is True:
        add("high", "Debuggable build (get-task-allow)",
            "The get-task-allow entitlement is true: other processes may "
            "attach a debugger and inspect memory (debuggable build).")
    if provisioning:
        if provisioning["expired"]:
            add("medium", "Provisioning profile expired",
                f"Profile '{provisioning['name']}' expired on "
                f"{provisioning['expiration_date']}.")
        if provisioning["provisioned_device_count"]:
            add("info", "Development provisioning profile",
                f"The profile is bound to "
                f"{provisioning['provisioned_device_count']} provisioned "
                "device(s), which indicates a development or ad-hoc build.")
    elif app_bundle:
        add("info", "No embedded provisioning profile",
            "embedded.mobileprovision is absent, as expected for an App "
            "Store build or a stripped package.")
    if schemes:
        add("info", "Custom URL schemes registered",
            "Deep-link entry points: " + ", ".join(schemes)
            + ". Validate every parameter arriving through these schemes.")
    if info_plist.get("UIFileSharingEnabled") is True:
        add("low", "iTunes file sharing enabled",
            "UIFileSharingEnabled=true exposes the Documents directory "
            "through file sharing.")
    if secrets_found:
        add("high", "Possible embedded secrets",
            f"{len(secrets_found)} candidate(s) found in strings "
            "(hardcoded secret). Rotate any that are live.")
    http_urls = [u for u in urls if u.startswith("http://")]
    if http_urls:
        add("low", "Cleartext HTTP endpoints in strings",
            f"{len(http_urls)} HTTP URL(s) found (cleartext transmission).")
    if usage_descriptions:
        add("info", "Sensitive privacy permissions declared",
            ", ".join(sorted(usage_descriptions)))
    minimum_os = str(info_plist.get("MinimumOSVersion") or "")
    try:
        if minimum_os and float(minimum_os.split(".")[0]) < 12:
            add("low", "Very old minimum iOS version",
                f"MinimumOSVersion is {minimum_os}; old system versions "
                "lack current platform protections.")
    except ValueError:
        pass
    if macho:
        for slice_info in macho["slices"]:
            arch = slice_info["architecture"]
            if not slice_info["pie"]:
                add("medium", f"Mach-O slice is not position-independent ({arch})",
                    "MH_PIE is absent, which weakens ASLR for the main "
                    "executable.")
            if slice_info["encrypted"]:
                add("info", f"Executable is FairPlay-encrypted ({arch})",
                    "cryptid is non-zero: static analysis is limited "
                    "until a decrypted dump is obtained from a device.")
            elif slice_info["encrypted"] is False:
                add("info", f"Executable is not encrypted ({arch})",
                    "cryptid is zero: the binary can be analysed directly "
                    "with a disassembler.")
    elif macho_error and app_bundle:
        add("low", "Mach-O inspection failed", macho_error)
    lowered = joined.lower()
    jailbreak_markers = [marker for marker in
                         ("cydia", "substrate", "frida", "cycript",
                          "/applications/cydia.app", "jailbreak")
                         if marker in lowered]
    if jailbreak_markers:
        add("info", "Jailbreak or instrumentation checks present",
            "Markers found in strings: " + ", ".join(jailbreak_markers))

    return {
        "filename": filename,
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_count": len(names),
        "inventory": inventory,
        "inventory_truncated": len(infos) > MAX_INVENTORY,
        "app_bundles": app_bundles,
        "app_bundle": app_bundle,
        "bundle_id": str(info_plist.get("CFBundleIdentifier") or ""),
        "app_name": str(info_plist.get("CFBundleDisplayName")
                        or info_plist.get("CFBundleName") or ""),
        "executable_name": executable_name,
        "executable_path": executable_path,
        "version": str(info_plist.get("CFBundleShortVersionString") or ""),
        "build": str(info_plist.get("CFBundleVersion") or ""),
        "minimum_os": minimum_os,
        "platform": str(info_plist.get("DTPlatformName") or ""),
        "sdk_name": str(info_plist.get("DTSDKName") or ""),
        "device_families": _json_safe(info_plist.get("UIDeviceFamily") or []),
        "info_plist": _json_safe(info_plist),
        "plist_error": plist_error,
        "url_schemes": schemes,
        "queries_schemes": queries_schemes,
        "background_modes": background_modes,
        "app_transport_security": ats,
        "usage_descriptions": usage_descriptions,
        "entitlements": entitlements,
        "entitlements_source": entitlements_source,
        "provisioning": provisioning,
        "frameworks": frameworks,
        "app_extensions": extensions,
        "dylib_files": dylib_files,
        "macho": macho,
        "macho_error": macho_error,
        "architectures": sorted({s["architecture"]
                                  for s in (macho or {}).get("slices", [])}),
        "strings_scanned_files": scanned,
        "urls": urls,
        "emails": emails,
        "ips": ips,
        "possible_flags": flags,
        "secrets": secrets_found,
        "findings": findings,
        "next_steps": [
            "Load the decrypted executable in Ghidra or Hopper and review "
            "the Objective-C and Swift class and method inventory.",
            "Test every registered URL scheme with malformed parameters "
            "on a test device.",
            "Inspect keychain access groups and app groups for data "
            "shared with extensions.",
            "Run dynamically with Frida or objection: check certificate "
            "pinning, jailbreak detection and local storage.",
            "Review embedded secrets and rotate any that are live.",
        ],
    }


def analyze_ipa_file(path: str | Path) -> dict:
    path = Path(path).expanduser()
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    if path.stat().st_size > MAX_INPUT:
        raise ValueError("IPA exceeds the maximum analysable size.")
    return analyze_ipa_bytes(path.read_bytes(), path.name)


def _inline(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")[:500]


def report_markdown(result: dict, redact: bool = False) -> str:
    """Render an IPA analysis as a formal Markdown report.

    With ``redact=True`` secret candidates and possible flag values are
    masked and the whole document passes through secret redaction.
    """
    a = result
    lines = [
        f"# IPA Autopsy Report: {a.get('filename') or 'unknown.ipa'}",
        "",
        "## Identity",
        f"- Size: {a.get('size', 0)} bytes",
        f"- MD5: `{a.get('md5', '')}`",
        f"- SHA-1: `{a.get('sha1', '')}`",
        f"- SHA-256: `{a.get('sha256', '')}`",
        f"- Files in archive: {a.get('file_count', 0)}",
        f"- Application bundle: `{a.get('app_bundle') or 'not found'}`",
        "",
        "## Application",
        f"- Name: {_inline(a.get('app_name') or 'unknown')}",
        f"- Bundle identifier: `{_inline(a.get('bundle_id') or 'unknown')}`",
        f"- Version: {_inline(a.get('version') or '?')} "
        f"(build {_inline(a.get('build') or '?')})",
        f"- Minimum iOS version: {_inline(a.get('minimum_os') or '?')}",
        f"- Executable: `{_inline(a.get('executable_path') or 'unknown')}`",
        f"- Architectures: {', '.join(a.get('architectures') or []) or 'unknown'}",
        "",
        "## URL schemes",
    ]
    lines += [f"- `{_inline(s)}://`" for s in a.get("url_schemes", [])] \
        or ["- None registered."]
    if a.get("queries_schemes"):
        lines += ["", "Queried schemes: "
                  + ", ".join(f"`{_inline(s)}`" for s in a["queries_schemes"])]

    lines += ["", "## Entitlements and provisioning"]
    provisioning = a.get("provisioning")
    if provisioning:
        lines += [
            f"- Profile: {_inline(provisioning.get('name') or 'unnamed')} "
            f"(team {_inline(provisioning.get('team_name') or '?')})",
            f"- Expires: {_inline(provisioning.get('expiration_date') or '?')}"
            + (" (expired)" if provisioning.get("expired") else ""),
            f"- Provisioned devices: "
            f"{provisioning.get('provisioned_device_count', 0)}",
        ]
    else:
        lines.append("- No embedded provisioning profile.")
    entitlements = a.get("entitlements") or {}
    if entitlements:
        lines.append(f"- Entitlements source: "
                     f"{_inline(a.get('entitlements_source') or 'unknown')}")
        for key in sorted(entitlements):
            lines.append(f"- `{_inline(key)}`: "
                         f"`{_inline(entitlements[key])}`")
    else:
        lines.append("- No entitlements recovered.")

    lines += ["", "## Embedded code",
              "- Frameworks: "
              + (", ".join(f"`{_inline(f)}`"
                           for f in a.get("frameworks", [])) or "none"),
              "- App extensions: "
              + (", ".join(f"`{_inline(e)}`"
                           for e in a.get("app_extensions", [])) or "none"),
              "- Dynamic libraries: "
              + (", ".join(f"`{_inline(d)}`"
                           for d in a.get("dylib_files", [])) or "none")]

    macho = a.get("macho")
    lines += ["", "## Mach-O executable"]
    if macho:
        lines.append(f"- Format: {macho.get('magic', '?')}"
                     + (" (fat)" if macho.get("fat") else ""))
        for slice_info in macho.get("slices", []):
            lines += [
                f"### Slice: {slice_info.get('architecture', '?')} "
                f"({slice_info.get('file_type', '?')})",
                f"- PIE: {'yes' if slice_info.get('pie') else 'no'}; "
                f"FairPlay encrypted: "
                f"{'yes' if slice_info.get('encrypted') else 'no' if slice_info.get('encrypted') is False else 'unknown'}",
                f"- UUID: `{slice_info.get('uuid') or 'none'}`",
                f"- Platform / minimum OS / SDK: "
                f"{slice_info.get('platform') or '?'} / "
                f"{slice_info.get('minimum_os') or '?'} / "
                f"{slice_info.get('sdk_version') or '?'}",
                "- Load commands: "
                + (", ".join(c["command"]
                             for c in slice_info.get("load_commands", []))
                   or "none"),
                "- Linked libraries:",
            ]
            lines += [f"  - `{_inline(d)}`"
                      for d in slice_info.get("dylibs", [])] or ["  - None."]
            if slice_info.get("rpaths"):
                lines.append("- Rpaths: "
                             + ", ".join(f"`{_inline(r)}`"
                                         for r in slice_info["rpaths"]))
    else:
        lines.append(f"- {a.get('macho_error') or 'Not inspected.'}")

    lines += ["", "## Findings"]
    for finding in a.get("findings", []):
        lines.append(f"- [{str(finding.get('severity', 'info')).upper()}] "
                     f"{_inline(finding.get('title', ''))}: "
                     f"{_inline(finding.get('detail', ''))}")
    if not a.get("findings"):
        lines.append("- No findings from static checks.")

    lines += ["", "## URLs"]
    lines += [f"- {_inline(u)}" for u in a.get("urls", [])] or ["- None found."]
    lines += ["", "## Possible secrets"]
    for secret in a.get("secrets", []):
        value = "***redacted***" if redact else secret.get("value", "")
        lines.append(f"- {_inline(secret.get('type', 'Secret'))}: `{_inline(value)}`")
    if not a.get("secrets"):
        lines.append("- None found.")
    lines += ["", "## Possible flags"]
    for flag in a.get("possible_flags", []):
        value = "***redacted***" if redact else flag
        lines.append(f"- `{_inline(value)}`")
    if not a.get("possible_flags"):
        lines.append("- None found.")
    lines += ["", "## Recommended next steps"]
    lines += [f"- {step}" for step in a.get("next_steps", [])]
    lines.append("")
    report = "\n".join(lines)
    return redact_secrets(report) if redact else report
