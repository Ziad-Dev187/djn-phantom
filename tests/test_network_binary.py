"""Tests for Djn Phantom v1.2.0 network and binary laboratories.

All fixtures are constructed byte by byte in this file: a pcap/pcapng
capture carrying DNS, HTTP, FTP, and TLS traffic; a minimal ELF shared
object; and a minimal PE executable. Nothing touches the network or
executes a command.
"""
from __future__ import annotations

import base64
import struct
import unittest

from djn_phantom import pcap, pwn_lab, reverse_lab


# ---------------------------------------------------------------------------
# Packet fixture builders
# ---------------------------------------------------------------------------

def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes.fromhex("aabbccddeeff") + bytes.fromhex("112233445566") + \
        struct.pack(">H", ethertype) + payload


def _ipv4(payload: bytes, protocol: int, src=(10, 0, 0, 2), dst=(93, 184, 216, 34)) -> bytes:
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0x4000,
                         64, protocol, 0)
    return header + bytes(src) + bytes(dst) + payload


def _udp(payload: bytes, src_port: int, dst_port: int) -> bytes:
    return struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _tcp(payload: bytes, src_port: int, dst_port: int, flags: int = 0x18) -> bytes:
    header = struct.pack(">HHIIBBHHH", src_port, dst_port, 1000, 2000,
                         5 << 4, flags, 65535, 0, 0)
    return header + payload


def _dns_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode()
                    for label in name.split(".")) + b"\x00"


def _dns_query() -> bytes:
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + \
        _dns_name("example.com") + struct.pack(">HH", 1, 1)


def _dns_response() -> bytes:
    return struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + \
        _dns_name("example.com") + struct.pack(">HH", 1, 1) + \
        b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])


def _tls_client_hello(server_name: str = "secure.example.com") -> bytes:
    name = server_name.encode()
    sni = struct.pack(">H", len(name) + 3) + b"\x00" + struct.pack(">H", len(name)) + name
    alpn = struct.pack(">H", 3) + b"\x02h2"
    versions = bytes([4]) + struct.pack(">HH", 0x0304, 0x0303)
    extensions = b"".join(
        struct.pack(">HH", ext_type, len(ext_data)) + ext_data
        for ext_type, ext_data in ((0, sni), (16, alpn), (43, versions)))
    body = struct.pack(">H", 0x0303) + bytes(32) + b"\x00" + \
        struct.pack(">H", 4) + struct.pack(">HH", 0x1301, 0x1302) + \
        b"\x01\x00" + struct.pack(">H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _sample_frames() -> list[bytes]:
    basic = base64.b64encode(b"admin:s3cret").decode()
    http_request = (
        f"GET /download?id=7 HTTP/1.1\r\nHost: example.com\r\n"
        f"Authorization: Basic {basic}\r\nUser-Agent: PhantomTest\r\n\r\n"
    ).encode()
    http_body = b"See https://example.com/loot and flag{dns_http_tls_lab}\n"
    http_response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Disposition: attachment; filename=\"loot.txt\"\r\n"
        b"Set-Cookie: session=abc123\r\n"
        b"Content-Length: " + str(len(http_body)).encode() + b"\r\n\r\n" + http_body
    )
    return [
        _ethernet(_ipv4(_udp(_dns_query(), 53000, 53), 17, dst=(8, 8, 8, 8))),
        _ethernet(_ipv4(_udp(_dns_response(), 53, 53000), 17,
                        src=(8, 8, 8, 8), dst=(10, 0, 0, 2))),
        _ethernet(_ipv4(_tcp(http_request, 49152, 80), 6)),
        _ethernet(_ipv4(_tcp(http_response, 80, 49152), 6,
                        src=(93, 184, 216, 34), dst=(10, 0, 0, 2))),
        _ethernet(_ipv4(_tcp(b"USER bob\r\n", 49153, 21), 6)),
        _ethernet(_ipv4(_tcp(b"PASS hunter2\r\n", 49153, 21), 6)),
        _ethernet(_ipv4(_tcp(b"RETR secret.txt\r\n", 49153, 21), 6)),
        _ethernet(_ipv4(_tcp(_tls_client_hello(), 49154, 443), 6)),
    ]


def _classic_pcap(frames: list[bytes]) -> bytes:
    capture = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        capture += struct.pack("<IIII", 1_700_000_000 + index, 500_000,
                               len(frame), len(frame)) + frame
    return capture


def _pcapng(frames: list[bytes]) -> bytes:
    def block(block_type: int, body: bytes) -> bytes:
        padded = body + b"\x00" * ((-len(body)) % 4)
        total = 12 + len(padded)
        return struct.pack("<II", block_type, total) + padded + struct.pack("<I", total)

    capture = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    capture += block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    for index, frame in enumerate(frames):
        timestamp = (1_700_000_000 + index) * 1_000_000
        body = struct.pack("<IIIII", 0, timestamp >> 32, timestamp & 0xFFFFFFFF,
                           len(frame), len(frame)) + frame
        capture += block(0x00000006, body)
    return capture


class PcapTests(unittest.TestCase):
    def setUp(self):
        self.result = pcap.analyze_pcap_bytes(_classic_pcap(_sample_frames()),
                                              "sample.pcap")

    def test_statistics_and_protocols(self):
        self.assertEqual(self.result["format"], "pcap")
        self.assertEqual(self.result["statistics"]["packets"], 8)
        self.assertGreater(self.result["statistics"]["bytes"], 0)
        self.assertAlmostEqual(self.result["statistics"]["duration_seconds"], 7.0)
        names = {item["name"] for item in self.result["protocols"]}
        self.assertTrue({"Ethernet", "IPv4", "TCP", "UDP", "DNS", "HTTP",
                         "FTP", "TLS"} <= names)
        self.assertTrue(self.result["conversations"])
        self.assertTrue(any(item["address"] == "10.0.0.2"
                            for item in self.result["endpoints"]))

    def test_dns_http_ftp_tls_extraction(self):
        query = self.result["dns"]["queries"][0]
        self.assertEqual(query["questions"][0]["name"], "example.com")
        answer = self.result["dns"]["responses"][0]["answers"][0]
        self.assertEqual(answer["data"], "93.184.216.34")

        request = self.result["http"]["requests"][0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], "http://example.com/download?id=7")
        response = self.result["http"]["responses"][0]
        self.assertEqual(response["status"], 200)
        self.assertIn("https://example.com/loot", self.result["urls"])

        self.assertEqual(self.result["tls"]["server_names"], ["secure.example.com"])
        hello = self.result["tls"]["client_hellos"][0]
        self.assertEqual(hello["alpn"], ["h2"])

        credentials = {(item["protocol"], item["username"]): item["password"]
                       for item in self.result["credentials"]}
        self.assertEqual(credentials[("HTTP Basic", "admin")], "s3cret")
        self.assertEqual(credentials[("FTP", "bob")], "hunter2")

        self.assertEqual([item["value"] for item in self.result["flags"]],
                         ["flag{dns_http_tls_lab}"])
        file_names = {item["name"] for item in self.result["files"]}
        self.assertEqual(file_names, {"loot.txt", "secret.txt"})

    def test_pcapng_and_unknown_and_markdown(self):
        result = pcap.analyze_pcap_bytes(_pcapng(_sample_frames()[:2]), "sample.pcapng")
        self.assertEqual(result["format"], "pcapng")
        self.assertEqual(result["statistics"]["packets"], 2)
        self.assertEqual(result["dns"]["queries"][0]["questions"][0]["name"],
                         "example.com")

        unknown = pcap.analyze_pcap_bytes(b"not a capture", "bad.bin")
        self.assertEqual(unknown["format"], "unknown")
        self.assertTrue(unknown["errors"])

        markdown = pcap.summary_markdown(self.result)
        for heading in ("# Packet Capture Analysis: sample.pcap",
                        "## Protocol Hierarchy", "## Conversations",
                        "## DNS", "## HTTP", "## TLS Server Names (SNI)",
                        "## Credentials", "flag{dns_http_tls_lab}"):
            self.assertIn(heading, markdown)


# ---------------------------------------------------------------------------
# ELF fixture
# ---------------------------------------------------------------------------

def _minimal_elf() -> bytes:
    dynstr = b"\x00__stack_chk_fail\x00puts\x00main\x00printf_chk\x00libc.so.6\x00"
    name_offsets = {}
    for name in ("__stack_chk_fail", "puts", "main", "printf_chk", "libc.so.6"):
        name_offsets[name] = dynstr.index(name.encode())
    interpreter = b"/lib64/ld-linux-x86-64.so.2\x00"
    text = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" * 4
    rodata = b"hello\x00flag{elf_reverse_lab}\x00https://example.com/elf\x00"
    shstrtab = b"\x00.text\x00.rodata\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"

    header_size = 64
    program_count = 5
    offset = header_size + program_count * 56

    def place(blob: bytes, alignment: int = 1):
        nonlocal offset
        offset = (offset + alignment - 1) & ~(alignment - 1)
        start = offset
        offset += len(blob)
        return start

    interp_offset = place(interpreter)
    text_offset = place(text, 16)
    rodata_offset = place(rodata)
    dynstr_offset = place(dynstr)
    # Symbols: null, __stack_chk_fail (undef), puts (undef), main (defined),
    # printf_chk (undef). st_info: global function = 0x12.
    def symbol(name: str, shndx: int, value: int) -> bytes:
        return struct.pack("<IBBHQQ", name_offsets[name], 0x12, 0, shndx, value, 0)

    dynsym = bytes(24) + symbol("__stack_chk_fail", 0, 0) + symbol("puts", 0, 0) + \
        symbol("main", 1, text_offset) + symbol("printf_chk", 0, 0)
    dynsym_offset = place(dynsym, 8)
    dynamic_entries = [
        (1, name_offsets["libc.so.6"]),          # DT_NEEDED
        (5, dynstr_offset),                      # DT_STRTAB (vaddr == offset)
        (10, len(dynstr)),                       # DT_STRSZ
        (6, dynsym_offset),                      # DT_SYMTAB
        (24, 0),                                 # DT_BIND_NOW
        (0x6FFFFFFB, 0x08000001),                # DT_FLAGS_1: DF_1_PIE | DF_1_NOW
        (0, 0),
    ]
    dynamic = b"".join(struct.pack("<qQ", tag, value) for tag, value in dynamic_entries)
    dynamic_offset = place(dynamic, 8)
    shstrtab_offset = place(shstrtab)
    section_offset = (offset + 7) & ~7

    sections = [
        # name, type, flags, addr, offset, size, link, info, align, entsize
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (shstrtab.index(b".text"), 1, 0x6, text_offset, text_offset, len(text), 0, 0, 16, 0),
        (shstrtab.index(b".rodata"), 1, 0x2, rodata_offset, rodata_offset, len(rodata), 0, 0, 1, 0),
        (shstrtab.index(b".dynsym"), 11, 0x2, dynsym_offset, dynsym_offset, len(dynsym), 4, 1, 8, 24),
        (shstrtab.index(b".dynstr"), 3, 0x2, dynstr_offset, dynstr_offset, len(dynstr), 0, 0, 1, 0),
        (shstrtab.index(b".dynamic"), 6, 0x3, dynamic_offset, dynamic_offset, len(dynamic), 4, 0, 8, 16),
        (shstrtab.index(b".shstrtab"), 3, 0, 0, shstrtab_offset, len(shstrtab), 0, 0, 1, 0),
    ]
    total_size = section_offset + len(sections) * 64
    data = bytearray(total_size)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    data[0:64] = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, text_offset, header_size, section_offset,
        0, 64, 56, program_count, 64, len(sections), 6)

    def program_header(index, p_type, flags, p_offset, p_filesz):
        start = header_size + index * 56
        data[start:start + 56] = struct.pack(
            "<IIQQQQQQ", p_type, flags, p_offset, p_offset, p_offset,
            p_filesz, p_filesz, 0x1000)

    program_header(0, 1, 5, 0, total_size)                       # PT_LOAD r-x
    program_header(1, 3, 4, interp_offset, len(interpreter))     # PT_INTERP
    program_header(2, 2, 6, dynamic_offset, len(dynamic))        # PT_DYNAMIC
    program_header(3, 0x6474E551, 6, 0, 0)                       # PT_GNU_STACK rw
    program_header(4, 0x6474E552, 4, dynamic_offset, len(dynamic))  # PT_GNU_RELRO

    data[interp_offset:interp_offset + len(interpreter)] = interpreter
    data[text_offset:text_offset + len(text)] = text
    data[rodata_offset:rodata_offset + len(rodata)] = rodata
    data[dynstr_offset:dynstr_offset + len(dynstr)] = dynstr
    data[dynsym_offset:dynsym_offset + len(dynsym)] = dynsym
    data[dynamic_offset:dynamic_offset + len(dynamic)] = dynamic
    data[shstrtab_offset:shstrtab_offset + len(shstrtab)] = shstrtab
    for index, section in enumerate(sections):
        start = section_offset + index * 64
        data[start:start + 64] = struct.pack("<IIQQQQIIQQ", *section)
    return bytes(data)


# ---------------------------------------------------------------------------
# PE fixture
# ---------------------------------------------------------------------------

def _minimal_pe() -> bytes:
    data = bytearray(0xA00)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, 1_700_000_000,
                     0, 0, 240, 0x0022)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1000)          # entry RVA
    struct.pack_into("<Q", data, optional + 24, 0x140000000)     # image base
    # subsystem = console, DllCharacteristics = HIGH_ENTROPY_VA |
    # DYNAMIC_BASE (ASLR) | NX_COMPAT | GUARD_CF (CFG)
    struct.pack_into("<HH", data, optional + 68, 3, 0x20 | 0x40 | 0x100 | 0x4000)
    struct.pack_into("<I", data, optional + 108, 16)
    directories = optional + 112
    struct.pack_into("<II", data, directories + 0 * 8, 0x2000, 40)    # export
    struct.pack_into("<II", data, directories + 1 * 8, 0x2100, 40)    # import

    section_table = optional + 240
    for index, (name, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate((
            (b".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020),
            (b".rdata", 0x400, 0x2000, 0x400, 0x600, 0x40000040))):
        start = section_table + index * 40
        data[start:start + len(name)] = name
        struct.pack_into("<IIII", data, start + 8, vsize, vaddr, raw_size, raw_ptr)
        struct.pack_into("<I", data, start + 36, chars)
    data[0x400:0x410] = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" * 2

    def rva(rva_value: int) -> int:
        return 0x600 + (rva_value - 0x2000)

    # Export directory at RVA 0x2000.
    struct.pack_into("<IIHHIIIIIII", data, rva(0x2000), 0, 0, 0, 0, 0x2050,
                     1, 1, 1, 0x2040, 0x2044, 0x2048)
    struct.pack_into("<I", data, rva(0x2040), 0x1010)   # function RVA
    struct.pack_into("<I", data, rva(0x2044), 0x2060)   # name RVA
    struct.pack_into("<H", data, rva(0x2048), 0)        # ordinal index
    data[rva(0x2050):rva(0x2050) + 9] = b"test.dll\x00"
    data[rva(0x2060):rva(0x2060) + 9] = b"MyExport\x00"
    # Import descriptor at RVA 0x2100, ILT 0x2140, IAT 0x2160.
    struct.pack_into("<IIIII", data, rva(0x2100), 0x2140, 0, 0, 0x2180, 0x2160)
    thunks = [0x21A0, 0x21C0, (1 << 63) | 42, 0]
    for index, thunk in enumerate(thunks):
        struct.pack_into("<Q", data, rva(0x2140) + index * 8, thunk)
        struct.pack_into("<Q", data, rva(0x2160) + index * 8, thunk)
    data[rva(0x2180):rva(0x2180) + 13] = b"KERNEL32.dll\x00"
    data[rva(0x21A0):rva(0x21A0) + 14] = struct.pack("<H", 0) + b"CreateFileA\x00"
    cookie = b"__security_check_cookie\x00"
    data[rva(0x21C0):rva(0x21C0) + 2 + len(cookie)] = struct.pack("<H", 0) + cookie
    flag = b"flag{pe_reverse_lab}\x00"
    data[rva(0x2200):rva(0x2200) + len(flag)] = flag
    return bytes(data)


class ReverseLabTests(unittest.TestCase):
    def test_elf_analysis(self):
        data = _minimal_elf()
        result = reverse_lab.analyze_binary_bytes(data, "challenge")
        self.assertEqual(result["format"], "ELF")
        self.assertEqual(result["architecture"], "x86_64")
        self.assertEqual(result["bits"], 64)
        self.assertEqual(result["type"], "shared_object")
        self.assertEqual(result["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(result["needed_libraries"], ["libc.so.6"])
        protections = result["protections"]
        self.assertTrue(protections["nx"])
        self.assertTrue(protections["pie"])
        self.assertTrue(protections["aslr"])
        self.assertTrue(protections["canary"])
        self.assertEqual(protections["relro"], "full")
        self.assertIn("printf_chk", protections["fortify"])
        imported = {item["name"] for item in result["imports"]}
        self.assertTrue({"puts", "__stack_chk_fail", "printf_chk"} <= imported)
        self.assertEqual([item["name"] for item in result["exports"]], ["main"])
        section_names = {section["name"] for section in result["sections"]}
        self.assertTrue({".text", ".rodata", ".dynsym", ".dynamic"} <= section_names)
        flag = result["flags"][0]
        self.assertEqual(flag["value"], "flag{elf_reverse_lab}")
        self.assertEqual(flag["offset"], data.index(b"flag{elf_reverse_lab}"))
        strings = {item["value"]: item["offset"] for item in result["strings"]}
        self.assertEqual(strings["/lib64/ld-linux-x86-64.so.2"],
                         data.index(b"/lib64/ld-linux-x86-64.so.2"))

    def test_pe_analysis(self):
        result = reverse_lab.analyze_binary_bytes(_minimal_pe(), "challenge.exe")
        self.assertEqual(result["format"], "PE")
        self.assertEqual(result["architecture"], "x86_64")
        self.assertEqual(result["type"], "executable")
        self.assertEqual(result["entry_point"], 0x140001000)
        self.assertEqual(result["needed_libraries"], ["KERNEL32.dll"])
        protections = result["protections"]
        self.assertTrue(protections["nx"])
        self.assertTrue(protections["aslr"])
        self.assertTrue(protections["cfg"])
        self.assertTrue(protections["canary"])
        functions = result["imports"][0]["functions"]
        self.assertEqual(functions[0]["name"], "CreateFileA")
        self.assertEqual(functions[1]["name"], "__security_check_cookie")
        self.assertEqual(functions[2]["ordinal"], 42)
        self.assertEqual(result["exports"][0]["name"], "MyExport")
        self.assertEqual(result["exports"][0]["ordinal"], 1)
        self.assertEqual(result["exports"][0]["address"], 0x140001010)
        self.assertEqual([item["value"] for item in result["flags"]],
                         ["flag{pe_reverse_lab}"])

    def test_tools_templates_and_fingerprints(self):
        tools = reverse_lab.detect_reverse_tools()
        self.assertIn("gdb", tools)
        self.assertIn("ghidra", tools)
        for entry in tools.values():
            self.assertIsInstance(entry["available"], bool)

        templates = reverse_lab.tool_templates("my binary")
        self.assertIn("'my binary'", templates["checksec"])
        self.assertIn("analyzeHeadless", templates["ghidra_headless"])
        self.assertIn("r2 -A", templates["radare2_analysis"])

        comparison = reverse_lab.compare_function_fingerprints(
            ["main", "puts", "win"], ["main", "puts", "lose"])
        self.assertEqual(comparison["method"], "symbol_names")
        self.assertEqual(comparison["common"], ["main", "puts"])
        self.assertAlmostEqual(comparison["similarity"], 0.5)

        code = bytes(range(64))
        identical = reverse_lab.compare_function_fingerprints(code, code)
        self.assertEqual(identical["similarity"], 1.0)

        elf = reverse_lab.analyze_binary_bytes(_minimal_elf(), "challenge")
        against_list = reverse_lab.compare_function_fingerprints(
            elf, ["main", "puts"])
        self.assertIn("main", against_list["common"])

        unknown = reverse_lab.analyze_binary_bytes(b"\x00\x01\x02hello world", "blob")
        self.assertEqual(unknown["format"], "unknown")
        self.assertIn("sha256", unknown["hashes"])


class PwnLabTests(unittest.TestCase):
    def test_cyclic_pattern_and_find(self):
        self.assertEqual(pwn_lab.cyclic(20), b"aaaabaaacaaadaaaeaaa")
        pattern = pwn_lab.cyclic(2000)
        grams = {pattern[i:i + 4] for i in range(len(pattern) - 3)}
        self.assertEqual(len(grams), len(pattern) - 3)
        self.assertEqual(pwn_lab.cyclic_find(b"caaa"), 8)
        self.assertEqual(pwn_lab.cyclic_find(pattern[100:104]), 100)
        self.assertEqual(pwn_lab.cyclic_find(pwn_lab.u32(b"aaab")), 1)
        self.assertEqual(pwn_lab.cyclic_find(b"ZZZZ"), -1)
        self.assertEqual(pwn_lab.cyclic(0), b"")

    def test_rop_gadgets(self):
        data = (b"\x90\x5f\xc3"          # nop; pop rdi; ret
                b"\x5e\x41\x5f\xc3"      # pop rsi; pop r15; ret
                b"\x48\x31\xc0\xc3"      # xor rax, rax; ret
                b"\x0f\x05\xc3"          # syscall; ret
                b"\xff\xe4")             # jmp rsp
        gadgets = pwn_lab.find_rop_gadgets(data, "x86_64", base=0x400000)
        by_text = {gadget["instructions"]: gadget for gadget in gadgets}
        pop_rdi = [gadget for gadget in gadgets
                   if gadget["instructions"] == "pop rdi; ret"]
        self.assertIn(0x400001, [gadget["address"] for gadget in pop_rdi])
        self.assertIn("pop rsi; pop r15; ret", by_text)
        self.assertIn("xor rax, rax; ret", by_text)
        self.assertIn("syscall; ret", by_text)
        self.assertIn("jmp rsp", by_text)

        gadgets32 = pwn_lab.find_rop_gadgets(b"\x58\xc3", "x86", base=0x8048000)
        self.assertIn("pop eax; ret",
                      {gadget["instructions"] for gadget in gadgets32})
        with self.assertRaises(ValueError):
            pwn_lab.find_rop_gadgets(b"\xc3", "sparc")

    def test_xor_encode_shellcode(self):
        shellcode = b"\x31\xc0\x50\x68/bin/sh\x00"
        badchars = b"\x00\x0a\x0d"
        result = pwn_lab.xor_encode_shellcode(shellcode, badchars)
        self.assertTrue(result["success"])
        self.assertNotIn(result["key"], badchars)
        self.assertFalse(any(byte in badchars for byte in result["encoded"]))
        decoded = bytes(byte ^ result["key"] for byte in result["encoded"])
        self.assertEqual(decoded, shellcode)

        impossible = pwn_lab.xor_encode_shellcode(bytes(range(256)), b"\x00")
        self.assertFalse(impossible["success"])
        self.assertIn("reason", impossible)

    def _simulate_format_write(self, result: dict, offset: int) -> dict:
        payload = result["payload"]
        address_bytes = len(result["chunks"]) * 8
        fmt = payload[:-address_bytes]
        addresses = [pwn_lab.u64(payload[len(payload) - address_bytes + i * 8:
                                         len(payload) - address_bytes + i * 8 + 8])
                     for i in range(len(result["chunks"]))]
        memory: dict[int, int] = {}
        printed = 0
        index = 0
        while index < len(fmt):
            if fmt[index:index + 1] != b"%":
                printed += 1
                index += 1
                continue
            end = index + 1
            while fmt[end:end + 1].isdigit():
                end += 1
            number = int(fmt[index + 1:end]) if end > index + 1 else None
            if fmt[end:end + 1] == b"c":
                printed += number
                index = end + 1
            elif fmt[end:end + 1] == b"$":
                slot_end = end + 1
                while fmt[slot_end:slot_end + 1].isdigit():
                    slot_end += 1
                self.assertEqual(fmt[slot_end:slot_end + 2], b"hn")
                chunk = next(c for c in result["chunks"] if c["slot"] == number)
                # The packed address for this chunk must match its slot order.
                slot_index = chunk["slot"] - result["chunks"][0]["slot"]
                self.assertEqual(addresses[slot_index], chunk["address"])
                memory[chunk["address"]] = printed & 0xFFFF
                index = slot_end + 2
            else:  # pragma: no cover - defensive
                self.fail(f"Unexpected directive at {index}: {fmt[index:index + 8]!r}")
        return memory

    def test_format_string_helper(self):
        leak = pwn_lab.format_string_helper(6)
        self.assertEqual(leak["payload"], b"%6$p")
        self.assertEqual(pwn_lab.format_string_leak(6, 3), b"%6$p.%7$p.%8$p")

        result = pwn_lab.format_string_helper(6, {0x404040: 0x1234})
        memory = self._simulate_format_write(result, 6)
        self.assertEqual(memory[0x404040], 0x1234)
        self.assertTrue(result["payload"].endswith(pwn_lab.p64(0x404040)))

        multi = pwn_lab.format_string_helper(
            7, {0x404040: 0xDEADBEEF, 0x404050: 0x0042})
        memory = self._simulate_format_write(multi, 7)
        value = memory[0x404040] | (memory[0x404042] << 16)
        self.assertEqual(value, 0xDEADBEEF)
        self.assertEqual(memory[0x404050], 0x0042)

    def test_libc_leak_calc(self):
        offsets = {"puts": 0x875A0, "system": 0x55410, "binsh": 0x1B75AA}
        result = pwn_lab.libc_leak_calc(0x7FFFF7A875A0, "puts", offsets)
        self.assertEqual(result["libc_base"], 0x7FFFF7A00000)
        self.assertTrue(result["base_page_aligned"])
        self.assertEqual(result["addresses"]["system"], 0x7FFFF7A55410)
        self.assertEqual(result["addresses"]["binsh"], 0x7FFFF7BB75AA)

        misaligned = pwn_lab.libc_leak_calc(0x7FFFF7A875A1, "puts", offsets)
        self.assertFalse(misaligned["base_page_aligned"])
        self.assertIn("warning", misaligned)

        # Leak of __libc_start_main+243, as returned by a typical ret2libc.
        adjusted = pwn_lab.libc_leak_calc(0x7FFFF7A00000 + 0x26FC0 + 243,
                                          "__libc_start_main",
                                          {"__libc_start_main": 0x26FC0},
                                          adjust=243)
        self.assertEqual(adjusted["libc_base"], 0x7FFFF7A00000)

        default = pwn_lab.libc_leak_calc(
            0x7FFFF7A00000 + pwn_lab.DEFAULT_LIBC_OFFSETS["puts"], "puts")
        self.assertEqual(default["libc_base"], 0x7FFFF7A00000)
        self.assertIn("verify", default["offsets_source"])

        with self.assertRaises(ValueError):
            pwn_lab.libc_leak_calc(0x7FFFF7A875A0, "nonexistent", offsets)


if __name__ == "__main__":
    unittest.main()
