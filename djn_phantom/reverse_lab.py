"""Reverse engineering laboratory for Djn Phantom.

Formal, local-only static analysis of ELF and PE binaries using the Python
standard library only. The module parses headers, sections, program
headers, imports, exports, and symbols; evaluates standard exploit
mitigations (NX/DEP, PIE/ASLR, RELRO, stack canary, CFG, SafeSEH, and
FORTIFY); and extracts printable strings with their file offsets.

No binary is executed and no command is run. :func:`detect_reverse_tools`
only checks whether known tools exist on ``PATH``, and
:func:`tool_templates` returns command strings for the operator to review
and run manually.
"""
from __future__ import annotations

import hashlib
import math
import re
import shlex
import shutil
import struct
from collections import Counter

_FLAG_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")
_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+")
_INTERESTING_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|flag|/bin/(?:ba)?sh|"
    r"system|popen|exec[lv]|debug|admin|private[_ ]?key)")

_ELF_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
                 62: "x86_64", 75: "VAX", 88: "Renesas H8", 164: "Xtensa",
                 183: "AArch64", 243: "RISC-V"}
_ELF_TYPES = {0: "none", 1: "relocatable", 2: "executable", 3: "shared_object",
              4: "core"}
_PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0x01C0: "ARM", 0x01C4: "ARMv7",
                0xAA64: "AArch64", 0x0200: "IA-64"}
_PE_SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_console",
                  9: "windows_ce_gui", 10: "efi_application"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((count / total) * math.log2(count / total)
                      for count in counts.values()), 4)


def extract_strings(data: bytes, min_length: int = 4, limit: int = 2000) -> list[dict]:
    """Extract ASCII and UTF-16LE printable strings with file offsets."""
    strings: list[dict] = []
    for match in re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, data):
        strings.append({"offset": match.start(),
                        "value": match.group(0).decode("ascii"),
                        "encoding": "ascii", "length": len(match.group(0))})
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length, data):
        strings.append({"offset": match.start(),
                        "value": match.group(0).decode("utf-16le"),
                        "encoding": "utf-16le", "length": len(match.group(0)) // 2})
    strings.sort(key=lambda item: item["offset"])
    return strings[:limit]


def _interesting_strings(strings: list[dict]) -> dict:
    flags, urls, interesting = [], [], []
    for item in strings:
        value = item["value"]
        for match in _FLAG_RE.finditer(value):
            flags.append({"value": match.group(0), "offset": item["offset"]})
        for match in _URL_RE.finditer(value):
            urls.append({"value": match.group(0), "offset": item["offset"]})
        if _INTERESTING_RE.search(value):
            interesting.append(item)
    return {"flags": flags, "urls": urls, "interesting": interesting[:100]}


def _cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------

def _analyze_elf(data: bytes) -> dict:
    if len(data) < 16:
        raise ValueError("Truncated ELF identification.")
    elf_class = data[4]           # 1 = 32-bit, 2 = 64-bit
    encoding = data[5]            # 1 = little-endian, 2 = big-endian
    if elf_class not in (1, 2) or encoding not in (1, 2):
        raise ValueError("Unsupported ELF class or data encoding.")
    is64 = elf_class == 2
    endian = "<" if encoding == 1 else ">"
    if is64:
        if len(data) < 64:
            raise ValueError("Truncated ELF header.")
        (e_type, e_machine, _version, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
    else:
        if len(data) < 52:
            raise ValueError("Truncated ELF header.")
        (e_type, e_machine, _version, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)

    # --- program headers -------------------------------------------------
    segments = []
    interpreter = None
    dynamic_offset = dynamic_size = None
    gnu_stack_executable = None
    has_gnu_relro = False
    has_interp = False
    segment_names = {0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
                     4: "PT_NOTE", 6: "PT_PHDR", 7: "PT_TLS",
                     0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
                     0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY"}
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        try:
            if is64:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = \
                    struct.unpack_from(endian + "IIQQQQQQ", data, offset)
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = \
                    struct.unpack_from(endian + "IIIIIIII", data, offset)
        except struct.error:
            break
        segments.append({
            "type": segment_names.get(p_type, f"PT_{p_type:#x}"),
            "offset": p_offset, "virtual_address": p_vaddr,
            "file_size": p_filesz, "memory_size": p_memsz,
            "flags": "".join(letter for bit, letter in ((4, "r"), (2, "w"), (1, "x"))
                             if p_flags & bit) or "-",
            "alignment": p_align,
        })
        if p_type == 3:
            has_interp = True
            interpreter = _cstring(data, p_offset)
        elif p_type == 2:
            dynamic_offset, dynamic_size = p_offset, p_filesz
        elif p_type == 0x6474E551:
            gnu_stack_executable = bool(p_flags & 1)
        elif p_type == 0x6474E552:
            has_gnu_relro = True

    # --- section headers --------------------------------------------------
    raw_sections = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        try:
            if is64:
                (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                 sh_link, sh_info, sh_align, sh_entsize) = struct.unpack_from(
                    endian + "IIQQQQIIQQ", data, offset)
            else:
                (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                 sh_link, sh_info, sh_align, sh_entsize) = struct.unpack_from(
                    endian + "IIIIIIIIII", data, offset)
        except struct.error:
            break
        raw_sections.append({"name_offset": sh_name, "type_id": sh_type,
                             "flags_bits": sh_flags, "address": sh_addr,
                             "offset": sh_offset, "size": sh_size,
                             "link": sh_link, "info": sh_info,
                             "alignment": sh_align, "entry_size": sh_entsize})
    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_sections):
        header = raw_sections[e_shstrndx]
        shstrtab = data[header["offset"]:header["offset"] + header["size"]]
    section_types = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB",
                     4: "RELA", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS",
                     9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY"}
    sections = []
    for header in raw_sections:
        name = _cstring(shstrtab, header["name_offset"]) if shstrtab else ""
        content = b"" if header["type_id"] == 8 else \
            data[header["offset"]:header["offset"] + header["size"]]
        sections.append({
            "name": name,
            "type": section_types.get(header["type_id"], str(header["type_id"])),
            "address": header["address"], "offset": header["offset"],
            "size": header["size"],
            "flags": "".join(letter for bit, letter in
                             ((0x1, "w"), (0x2, "a"), (0x4, "x"), (0x10, "m"),
                              (0x20, "s"), (0x40, "i"), (0x200, "t"))
                             if header["flags_bits"] & bit),
            "entropy": _entropy(content),
            "_link": header["link"], "_entry_size": header["entry_size"],
            "_type_id": header["type_id"],
        })

    # --- dynamic tags ------------------------------------------------------
    needed, rpath, runpath = [], None, None
    bind_now = False
    flags_1 = 0
    soname = None
    dynamic_strings_offset = None
    # First pass: locate the dynamic string table address.
    dynamic_entries = []
    if dynamic_offset is not None:
        entry_size = 16 if is64 else 8
        fmt = endian + ("qQ" if is64 else "iI")
        count = (dynamic_size or 0) // entry_size
        for index in range(count):
            try:
                tag, value = struct.unpack_from(fmt, data, dynamic_offset + index * entry_size)
            except struct.error:
                break
            dynamic_entries.append((tag, value))
            if tag == 0:
                break
            if tag == 5:  # DT_STRTAB (virtual address)
                dynamic_strings_offset = value
        # Translate the DT_STRTAB virtual address to a file offset.
        if dynamic_strings_offset is not None:
            for segment in segments:
                start = segment["virtual_address"]
                if start <= dynamic_strings_offset < start + segment["file_size"]:
                    dynamic_strings_offset = segment["offset"] + (dynamic_strings_offset - start)
                    break
            else:
                # Fall back to the .dynstr section when present.
                for section in sections:
                    if section["name"] == ".dynstr":
                        dynamic_strings_offset = section["offset"]
                        break
    for tag, value in dynamic_entries:
        if tag == 1 and dynamic_strings_offset is not None:      # DT_NEEDED
            needed.append(_cstring(data, dynamic_strings_offset + value))
        elif tag == 14 and dynamic_strings_offset is not None:   # DT_SONAME
            soname = _cstring(data, dynamic_strings_offset + value)
        elif tag == 15 and dynamic_strings_offset is not None:   # DT_RPATH
            rpath = _cstring(data, dynamic_strings_offset + value)
        elif tag == 29 and dynamic_strings_offset is not None:   # DT_RUNPATH
            runpath = _cstring(data, dynamic_strings_offset + value)
        elif tag == 24:                                          # DT_BIND_NOW
            bind_now = True
        elif tag == 30 and value & 0x8:                          # DT_FLAGS BIND_NOW
            bind_now = True
        elif tag == 0x6FFFFFFB:                                  # DT_FLAGS_1
            flags_1 = value
            if value & 0x1:                                      # DF_1_NOW
                bind_now = True

    # --- symbols -----------------------------------------------------------
    symbols: list[dict] = []
    for section in sections:
        if section["_type_id"] not in (2, 11):  # SYMTAB / DYNSYM
            continue
        strtab_section = sections[section["_link"]] if section["_link"] < len(sections) else None
        if strtab_section is None:
            continue
        strtab = data[strtab_section["offset"]:
                      strtab_section["offset"] + strtab_section["size"]]
        entry_size = section["_entry_size"] or (24 if is64 else 16)
        source = "dynamic" if section["_type_id"] == 11 else "symbol_table"
        for index in range(section["size"] // entry_size):
            offset = section["offset"] + index * entry_size
            try:
                if is64:
                    st_name, st_info, _other, st_shndx, st_value, st_size = \
                        struct.unpack_from(endian + "IBBHQQ", data, offset)
                else:
                    st_name, st_value, st_size, st_info, _other, st_shndx = \
                        struct.unpack_from(endian + "IIIBBH", data, offset)
            except struct.error:
                break
            name = _cstring(strtab, st_name)
            if not name:
                continue
            binding = {0: "local", 1: "global", 2: "weak"}.get(st_info >> 4, str(st_info >> 4))
            sym_type = {0: "notype", 1: "object", 2: "function", 3: "section",
                        4: "file", 6: "tls"}.get(st_info & 0xF, str(st_info & 0xF))
            symbols.append({"name": name, "address": st_value, "size": st_size,
                            "binding": binding, "type": sym_type,
                            "defined": st_shndx != 0, "source": source})
    for section in sections:
        for private in ("_link", "_entry_size", "_type_id"):
            section.pop(private, None)

    imports = sorted({symbol["name"] for symbol in symbols
                      if not symbol["defined"] and symbol["source"] == "dynamic"})
    exports = sorted({symbol["name"] for symbol in symbols
                      if symbol["defined"] and symbol["binding"] in ("global", "weak")
                      and symbol["source"] == "dynamic"})
    all_names = {symbol["name"] for symbol in symbols}
    canary = "__stack_chk_fail" in all_names or "__stack_chk_guard" in all_names
    fortified = sorted(name for name in all_names if name.endswith("_chk")
                       and name != "__stack_chk_fail")
    is_pie = e_type == 3 and (has_interp or bool(flags_1 & 0x08000000))  # DF_1_PIE
    if has_gnu_relro and bind_now:
        relro = "full"
    elif has_gnu_relro:
        relro = "partial"
    else:
        relro = "none"
    protections = {
        "nx": (not gnu_stack_executable) if gnu_stack_executable is not None else False,
        "pie": is_pie,
        "relro": relro,
        "canary": canary,
        "aslr": is_pie,  # ASLR requires a position-independent executable.
        "cfg": None,     # Control Flow Guard is a PE concept.
        "fortify": fortified,
        "stripped": not any(section["name"] == ".symtab" for section in sections),
        "rpath": rpath,
        "runpath": runpath,
    }
    return {
        "format": "ELF",
        "architecture": _ELF_MACHINES.get(e_machine, f"machine {e_machine}"),
        "bits": 64 if is64 else 32,
        "endianness": "little" if encoding == 1 else "big",
        "type": _ELF_TYPES.get(e_type, str(e_type)),
        "entry_point": e_entry,
        "interpreter": interpreter,
        "soname": soname,
        "needed_libraries": needed,
        "sections": sections,
        "segments": segments,
        "imports": [{"name": name} for name in imports],
        "exports": [{"name": name} for name in exports],
        "symbols": symbols,
        "protections": protections,
    }


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------

def _analyze_pe(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Missing DOS MZ signature.")
    pe_offset, = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature.")
    coff = pe_offset + 4
    machine, section_count, timestamp, _symtab, _nsyms, optional_size, characteristics = \
        struct.unpack_from("<HHIIIHH", data, coff)
    optional = coff + 20
    if optional + 2 > len(data):
        raise ValueError("Truncated PE optional header.")
    magic, = struct.unpack_from("<H", data, optional)
    is64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"Unsupported PE optional header magic {magic:#x}.")
    if is64:
        entry_point, = struct.unpack_from("<I", data, optional + 16)
        image_base, = struct.unpack_from("<Q", data, optional + 24)
        subsystem, dll_characteristics = struct.unpack_from("<HH", data, optional + 68)
        directory_offset = optional + 112
        directory_count_offset = optional + 108
    else:
        entry_point, = struct.unpack_from("<I", data, optional + 16)
        image_base, = struct.unpack_from("<I", data, optional + 28)
        subsystem, dll_characteristics = struct.unpack_from("<HH", data, optional + 68)
        directory_offset = optional + 96
        directory_count_offset = optional + 92
    directory_count = 0
    if directory_count_offset + 4 <= len(data):
        directory_count, = struct.unpack_from("<I", data, directory_count_offset)
    directory_names = ["export", "import", "resource", "exception", "certificate",
                       "relocation", "debug", "architecture", "global_ptr", "tls",
                       "load_config", "bound_import", "iat", "delay_import",
                       "clr_runtime", "reserved"]
    directories = {}
    for index in range(min(directory_count, 16)):
        offset = directory_offset + index * 8
        if offset + 8 > len(data):
            break
        rva, size = struct.unpack_from("<II", data, offset)
        directories[directory_names[index]] = {"rva": rva, "size": size}

    section_offset = optional + optional_size
    sections = []
    for index in range(section_count):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            break
        name = data[offset:offset + 8].split(b"\x00")[0].decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, offset + 8)
        section_characteristics, = struct.unpack_from("<I", data, offset + 36)
        content = data[raw_offset:raw_offset + raw_size]
        sections.append({
            "name": name, "address": image_base + virtual_address,
            "virtual_address": virtual_address, "virtual_size": virtual_size,
            "offset": raw_offset, "size": raw_size,
            "flags": "".join(letter for bit, letter in
                             ((0x40000000, "r"), (0x80000000, "w"), (0x20000000, "x"))
                             if section_characteristics & bit),
            "entropy": _entropy(content),
        })

    def rva_to_offset(rva: int) -> int | None:
        for section in sections:
            start = section["virtual_address"]
            span = max(section["virtual_size"], section["size"])
            if start <= rva < start + span:
                return section["offset"] + (rva - start)
        return rva if rva < len(data) else None

    # --- imports -----------------------------------------------------------
    imports: list[dict] = []
    import_dir = directories.get("import", {})
    if import_dir.get("rva"):
        descriptor = rva_to_offset(import_dir["rva"])
        thunk_size = 8 if is64 else 4
        thunk_fmt = "<Q" if is64 else "<I"
        ordinal_flag = 1 << (63 if is64 else 31)
        while descriptor is not None and descriptor + 20 <= len(data):
            original_first, _stamp, _chain, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, descriptor)
            if original_first == 0 and name_rva == 0 and first_thunk == 0:
                break
            dll_name_offset = rva_to_offset(name_rva)
            dll_name = _cstring(data, dll_name_offset) if dll_name_offset is not None else ""
            thunk_rva = original_first or first_thunk
            thunk_offset = rva_to_offset(thunk_rva)
            functions = []
            while thunk_offset is not None and thunk_offset + thunk_size <= len(data):
                value, = struct.unpack_from(thunk_fmt, data, thunk_offset)
                if value == 0:
                    break
                if value & ordinal_flag:
                    functions.append({"name": None, "ordinal": value & 0xFFFF})
                else:
                    hint_name = rva_to_offset(value & 0x7FFFFFFF)
                    if hint_name is not None and hint_name + 2 <= len(data):
                        functions.append({"name": _cstring(data, hint_name + 2),
                                          "hint": struct.unpack_from("<H", data, hint_name)[0]})
                thunk_offset += thunk_size
            imports.append({"library": dll_name, "functions": functions})
            descriptor += 20

    # --- exports -------------------------------------------------------------
    exports: list[dict] = []
    export_dir = directories.get("export", {})
    if export_dir.get("rva"):
        offset = rva_to_offset(export_dir["rva"])
        if offset is not None and offset + 40 <= len(data):
            (_flags, _stamp, _major, _minor, _name_rva, ordinal_base,
             function_count, name_count, functions_rva, names_rva,
             ordinals_rva) = struct.unpack_from("<IIHHIIIIIII", data, offset)
            names_offset = rva_to_offset(names_rva)
            ordinals_offset = rva_to_offset(ordinals_rva)
            functions_offset = rva_to_offset(functions_rva)
            for index in range(name_count):
                if names_offset is None or names_offset + index * 4 + 4 > len(data):
                    break
                name_rva, = struct.unpack_from("<I", data, names_offset + index * 4)
                name_offset = rva_to_offset(name_rva)
                ordinal_index = 0
                if ordinals_offset is not None and ordinals_offset + index * 2 + 2 <= len(data):
                    ordinal_index, = struct.unpack_from("<H", data,
                                                        ordinals_offset + index * 2)
                address = None
                if functions_offset is not None and \
                        functions_offset + ordinal_index * 4 + 4 <= len(data):
                    function_rva, = struct.unpack_from(
                        "<I", data, functions_offset + ordinal_index * 4)
                    address = image_base + function_rva
                exports.append({
                    "name": _cstring(data, name_offset) if name_offset is not None else "",
                    "ordinal": ordinal_base + ordinal_index,
                    "address": address,
                })

    # --- debug (PDB path) and overlay ---------------------------------------
    pdb_path = None
    debug_dir = directories.get("debug", {})
    if debug_dir.get("rva"):
        offset = rva_to_offset(debug_dir["rva"])
        if offset is not None and offset + 28 <= len(data):
            debug_type, debug_size, _addr, debug_pointer = struct.unpack_from(
                "<IIII", data, offset + 12)
            if debug_type == 2 and debug_pointer + 24 <= len(data):  # CodeView
                if data[debug_pointer:debug_pointer + 4] == b"RSDS":
                    pdb_path = _cstring(data, debug_pointer + 24)
    last_section_end = max((section["offset"] + section["size"]
                            for section in sections), default=0)
    overlay_size = max(0, len(data) - last_section_end)
    certificate = directories.get("certificate", {})
    if certificate.get("size"):
        overlay_size = max(0, overlay_size - certificate["size"])

    imported_names = {function["name"] for entry in imports
                      for function in entry["functions"] if function.get("name")}
    canary = any(name in imported_names for name in
                 ("__security_check_cookie", "__security_cookie")) or \
        b"__security_cookie" in data or b"__security_check_cookie" in data
    protections = {
        "nx": bool(dll_characteristics & 0x0100),          # NX_COMPAT (DEP)
        "pie": None,                                       # ELF concept.
        "relro": None,                                     # ELF concept.
        "canary": canary,                                  # /GS stack cookie.
        "aslr": bool(dll_characteristics & 0x0040),        # DYNAMIC_BASE
        "cfg": bool(dll_characteristics & 0x4000),         # GUARD_CF
        "high_entropy_va": bool(dll_characteristics & 0x0020),
        "force_integrity": bool(dll_characteristics & 0x0080),
        "no_seh": bool(dll_characteristics & 0x0400),
        "safe_seh": None,
        "fortify": [],
        "stripped": pdb_path is None,
        "rpath": None,
        "runpath": None,
    }
    # SafeSEH: load-config directory with a non-zero SE handler table (x86).
    load_config = directories.get("load_config", {})
    if load_config.get("rva") and not is64:
        offset = rva_to_offset(load_config["rva"])
        if offset is not None and offset + 72 <= len(data):
            se_handler_table, se_handler_count = struct.unpack_from("<II", data, offset + 64)
            protections["safe_seh"] = bool(se_handler_table and se_handler_count)
    elif protections["no_seh"]:
        protections["safe_seh"] = True

    is_dll = bool(characteristics & 0x2000)
    return {
        "format": "PE",
        "architecture": _PE_MACHINES.get(machine, f"machine {machine:#x}"),
        "bits": 64 if is64 else 32,
        "endianness": "little",
        "type": "dll" if is_dll else "executable",
        "entry_point": image_base + entry_point,
        "image_base": image_base,
        "timestamp": timestamp,
        "subsystem": _PE_SUBSYSTEMS.get(subsystem, str(subsystem)),
        "characteristics": characteristics,
        "dll_characteristics": dll_characteristics,
        "data_directories": directories,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "symbols": [{"name": name, "source": "import", "defined": False}
                    for name in sorted(imported_names)] +
                   [{"name": entry["name"], "source": "export", "defined": True,
                     "address": entry.get("address")} for entry in exports],
        "needed_libraries": [entry["library"] for entry in imports],
        "pdb_path": pdb_path,
        "overlay_size": overlay_size,
        "signed": bool(certificate.get("size")),
        "protections": protections,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_binary_bytes(data: bytes, filename: str = "binary") -> dict:
    """Statically analyze an ELF or PE binary held in memory.

    Returns a JSON-serializable dictionary with hashes, format metadata,
    sections (with entropy), imports, exports, symbols, exploit
    mitigations, and printable strings with file offsets. Unknown formats
    still receive hashes, entropy, and strings.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes.")
    data = bytes(data)
    strings = extract_strings(data)
    result: dict = {
        "filename": filename,
        "size": len(data),
        "hashes": {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "entropy": _entropy(data),
        "strings": strings,
        **_interesting_strings(strings),
    }
    try:
        if data[:4] == b"\x7fELF":
            result.update(_analyze_elf(data))
        elif data[:2] == b"MZ":
            result.update(_analyze_pe(data))
        elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                          b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                          b"\xca\xfe\xba\xbe"):
            result.update({"format": "Mach-O", "sections": [], "imports": [],
                           "exports": [], "symbols": [], "protections": {}})
        else:
            result.update({"format": "unknown", "sections": [], "imports": [],
                           "exports": [], "symbols": [], "protections": {}})
    except (ValueError, struct.error, IndexError) as error:
        result.update({"format": "unknown", "error": str(error), "sections": [],
                       "imports": [], "exports": [], "symbols": [],
                       "protections": {}})
    return result


_REVERSE_TOOLS = {
    "ghidra": (["analyzeHeadless", "ghidra"], "Decompiler and disassembler (headless analysis)."),
    "radare2": (["r2", "radare2"], "Disassembly, analysis, and debugging framework."),
    "rizin": (["rizin", "rz-bin"], "Fork of radare2 with rz-bin for binary metadata."),
    "cutter": (["cutter"], "Graphical interface for rizin/radare2."),
    "ida": (["ida64", "idat64", "ida", "idat"], "IDA disassembler/decompiler."),
    "gdb": (["gdb"], "GNU debugger; pair with GEF or pwndbg for exploitation work."),
    "objdump": (["objdump"], "Disassembly and section inspection (binutils)."),
    "readelf": (["readelf"], "ELF header, section, and symbol inspection."),
    "nm": (["nm"], "Symbol listing."),
    "strings": (["strings"], "Printable string extraction."),
    "checksec": (["checksec"], "Exploit mitigation summary."),
    "ltrace": (["ltrace"], "Library call tracing."),
    "strace": (["strace"], "System call tracing."),
    "binwalk": (["binwalk"], "Embedded file and firmware extraction."),
    "upx": (["upx"], "UPX packer/unpacker."),
    "xxd": (["xxd"], "Hex dump and patching."),
    "llvm-objdump": (["llvm-objdump"], "LLVM disassembler."),
    "ROPgadget": (["ROPgadget"], "ROP gadget search."),
    "ropper": (["ropper"], "ROP gadget search."),
}


def detect_reverse_tools() -> dict:
    """Report which reverse engineering tools exist on ``PATH``.

    This performs no command execution; it only resolves executable names.
    """
    report = {}
    for tool, (candidates, purpose) in _REVERSE_TOOLS.items():
        path = next((found for name in candidates
                     if (found := shutil.which(name))), None)
        report[tool] = {"available": path is not None, "path": path,
                        "purpose": purpose}
    return report


def tool_templates(filename: str = "binary") -> dict:
    """Return reviewable command templates for common reverse tools.

    The strings are documentation for the operator; nothing is executed.
    """
    target = shlex.quote(filename)
    return {
        "file_type": f"file {target}",
        "checksec": f"checksec --file={target}",
        "strings": f"strings -a -t x {target}",
        "readelf_all": f"readelf -a {target}",
        "objdump_disassembly": f"objdump -d -M intel {target}",
        "objdump_symbols": f"objdump -T {target}",
        "nm_dynamic": f"nm -D {target}",
        "ghidra_headless": (
            f"analyzeHeadless /tmp/ghidra-project PhantomProject -import {target} "
            "-postScript Decompile -deleteProject"),
        "radare2_analysis": f"r2 -A {target}   # then: afl, pdf @ main, iz, iS, ii",
        "rizin_analysis": f"rizin -A {target}   # then: afl, pdf @ main, iz, iS, ii",
        "gdb_gef": f"gdb -q {target}   # with GEF/pwndbg: checksec, vmmap, disas main",
        "ltrace": f"ltrace -f -s 200 {target}",
        "strace": f"strace -f -s 200 {target}",
        "binwalk": f"binwalk -e {target}",
        "upx_unpack": f"upx -d {target} -o {shlex.quote(filename + '.unpacked')}",
        "ropgadget": f"ROPgadget --binary {target}",
        "python_pwntools_checksec": (
            f"python3 -c \"from pwn import *; print(ELF({filename!r}).checksec())\""),
    }


def _fingerprint_names(value) -> set[str] | None:
    if isinstance(value, dict):
        names = set()
        for symbol in value.get("symbols", []):
            if isinstance(symbol, dict) and symbol.get("name"):
                names.add(symbol["name"])
        for entry in value.get("imports", []) + value.get("exports", []):
            if isinstance(entry, dict):
                if entry.get("name"):
                    names.add(entry["name"])
                for function in entry.get("functions", []):
                    if function.get("name"):
                        names.add(function["name"])
        return names or None
    if isinstance(value, (list, tuple, set)):
        names = set()
        for item in value:
            if isinstance(item, str):
                names.add(item)
            elif isinstance(item, dict) and item.get("name"):
                names.add(item["name"])
        return names
    return None


def _byte_ngrams(data: bytes, size: int = 4) -> set[bytes]:
    if len(data) < size:
        return {data} if data else set()
    return {data[index:index + size] for index in range(len(data) - size + 1)}


def compare_function_fingerprints(a, b) -> dict:
    """Compare two function/symbol fingerprints or raw code byte strings.

    Each argument may be an :func:`analyze_binary_bytes` result, a list of
    symbol names (or symbol dictionaries), or raw bytes. Symbol inputs are
    compared by name set; byte inputs are compared by 4-byte n-gram sets,
    which is robust to small patches. Returns a Jaccard similarity in
    ``[0, 1]`` together with the common and unique elements.
    """
    names_a, names_b = _fingerprint_names(a), _fingerprint_names(b)
    if names_a is not None and names_b is not None:
        common = names_a & names_b
        union = names_a | names_b
        return {
            "method": "symbol_names",
            "similarity": round(len(common) / len(union), 4) if union else 1.0,
            "common": sorted(common),
            "only_a": sorted(names_a - names_b),
            "only_b": sorted(names_b - names_a),
            "count_a": len(names_a),
            "count_b": len(names_b),
        }
    if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
        grams_a, grams_b = _byte_ngrams(bytes(a)), _byte_ngrams(bytes(b))
        common = grams_a & grams_b
        union = grams_a | grams_b
        return {
            "method": "byte_4grams",
            "similarity": round(len(common) / len(union), 4) if union else 1.0,
            "common": sorted(gram.hex() for gram in common)[:100],
            "only_a": sorted(gram.hex() for gram in grams_a - grams_b)[:100],
            "only_b": sorted(gram.hex() for gram in grams_b - grams_a)[:100],
            "count_a": len(grams_a),
            "count_b": len(grams_b),
        }
    raise TypeError("Arguments must both be analysis dictionaries, symbol "
                    "lists, or bytes.")
