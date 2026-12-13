"""Binary exploitation laboratory for Djn Phantom.

Formal, local-only helpers for CTF exploitation work, implemented with the
Python standard library only: de Bruijn cyclic patterns for offset
discovery, a backward-scan ROP gadget finder for x86/x86-64 (with basic
ARM/AArch64 terminators), single-byte XOR shellcode encoding that avoids
bad characters, format-string arbitrary-write payload construction, and
libc base calculation from a leaked address.

Nothing is executed and no network access is performed; every function
returns data for the operator to review.
"""
from __future__ import annotations

import string
import struct

# ---------------------------------------------------------------------------
# Packing helpers
# ---------------------------------------------------------------------------

def p64(value: int) -> bytes:
    """Pack an integer as a little-endian 64-bit word."""
    return struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)


def p32(value: int) -> bytes:
    """Pack an integer as a little-endian 32-bit word."""
    return struct.pack("<I", value & 0xFFFFFFFF)


def u64(data: bytes) -> int:
    """Unpack a little-endian 64-bit word, zero-padding short input."""
    return struct.unpack("<Q", bytes(data[:8]).ljust(8, b"\x00"))[0]


def u32(data: bytes) -> int:
    """Unpack a little-endian 32-bit word, zero-padding short input."""
    return struct.unpack("<I", bytes(data[:4]).ljust(4, b"\x00"))[0]


# ---------------------------------------------------------------------------
# Cyclic (de Bruijn) patterns
# ---------------------------------------------------------------------------

def _de_bruijn(alphabet: bytes, n: int):
    """Yield the de Bruijn sequence B(len(alphabet), n) (FKM algorithm)."""
    k = len(alphabet)
    a = [0] * (k * n)

    def db(t: int, p: int):
        if t > n:
            if n % p == 0:
                for index in range(1, p + 1):
                    yield alphabet[a[index]]
        else:
            a[t] = a[t - p]
            yield from db(t + 1, p)
            for symbol in range(a[t - p] + 1, k):
                a[t] = symbol
                yield from db(t + 1, t)

    yield from db(1, 1)


def cyclic(length: int, n: int = 4, alphabet: bytes = string.ascii_lowercase.encode()) -> bytes:
    """Generate a cyclic pattern of ``length`` bytes.

    Every ``n``-byte subsequence is unique, so the bytes found in a
    overwritten instruction pointer identify the exact offset. This
    matches the pwntools default (lowercase alphabet, ``n=4``):
    ``cyclic(20) == b'aaaabaaacaaadaaaeaaa'``.
    """
    if length < 0:
        raise ValueError("length must not be negative.")
    if n <= 0:
        raise ValueError("n must be positive.")
    if length == 0:
        return b""
    pattern = bytes(_de_bruijn(alphabet, n))
    if length <= len(pattern):
        return pattern[:length]
    repeats = (length // len(pattern)) + 1
    return (pattern * repeats)[:length]


def cyclic_find(value, n: int = 4, endian: str = "little",
                alphabet: bytes = string.ascii_lowercase.encode()) -> int:
    """Find the offset of ``value`` within the cyclic pattern.

    ``value`` may be bytes, a string, or an integer read from a register
    (packed with ``endian`` byte order before searching, as pwntools
    does). Returns ``-1`` when the subsequence does not occur.
    """
    if isinstance(value, int):
        if value < 0:
            raise ValueError("value must not be negative.")
        needle = value.to_bytes(max(n, (value.bit_length() + 7) // 8), endian)
        needle = needle[:n] if endian == "little" else needle[-n:]
    elif isinstance(value, str):
        needle = value.encode()
    else:
        needle = bytes(value)
    if not needle:
        return -1
    pattern = cyclic(len(alphabet) ** n + len(needle), n=n, alphabet=alphabet)
    return pattern.find(needle)


# ---------------------------------------------------------------------------
# ROP gadget search
# ---------------------------------------------------------------------------

_X86_REGS_64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
_X86_REGS_32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]


def _decode_x86_prefix(data: bytes, start: int, end: int, is64: bool):
    """Decode a short run of simple instructions from ``start`` to ``end``.

    Returns the instruction list when the bytes decode exactly to ``end``
    using only the small, gadget-relevant instruction subset; otherwise
    returns ``None``. This is intentionally a recognizer, not a full
    disassembler.
    """
    regs = _X86_REGS_64 if is64 else _X86_REGS_32
    instructions: list[str] = []
    pos = start
    while pos < end:
        byte = data[pos]
        remaining = end - pos
        rex = 0
        if is64 and 0x40 <= byte <= 0x4F and remaining >= 2:
            rex = byte
            byte = data[pos + 1]
            if byte in range(0x58, 0x60):  # pop r8-r15 / pop reg with REX
                reg = regs[byte - 0x58]
                if rex & 0x01:
                    reg = f"r{8 + (byte - 0x58)}"
                instructions.append(f"pop {reg}")
                pos += 2
                continue
            if byte in range(0x50, 0x58):  # push reg
                reg = regs[byte - 0x50]
                if rex & 0x01:
                    reg = f"r{8 + (byte - 0x50)}"
                instructions.append(f"push {reg}")
                pos += 2
                continue
            if byte == 0x31 and remaining >= 3:  # xor r/m64, r64
                modrm = data[pos + 2]
                if modrm >= 0xC0:
                    src = regs[(modrm >> 3) & 7]
                    dst = regs[modrm & 7]
                    if rex & 0x04:
                        src = f"r{8 + ((modrm >> 3) & 7)}"
                    if rex & 0x01:
                        dst = f"r{8 + (modrm & 7)}"
                    instructions.append(f"xor {dst}, {src}")
                    pos += 3
                    continue
                return None
            if byte == 0x89 and remaining >= 3:  # mov r/m64, r64
                modrm = data[pos + 2]
                if modrm >= 0xC0:
                    src = regs[(modrm >> 3) & 7]
                    dst = regs[modrm & 7]
                    if rex & 0x04:
                        src = f"r{8 + ((modrm >> 3) & 7)}"
                    if rex & 0x01:
                        dst = f"r{8 + (modrm & 7)}"
                    instructions.append(f"mov {dst}, {src}")
                    pos += 3
                    continue
                return None
            if byte == 0x8B and remaining >= 3:  # mov r64, r/m64
                modrm = data[pos + 2]
                if modrm >= 0xC0:
                    dst = regs[(modrm >> 3) & 7]
                    src = regs[modrm & 7]
                    if rex & 0x04:
                        dst = f"r{8 + ((modrm >> 3) & 7)}"
                    if rex & 0x01:
                        src = f"r{8 + (modrm & 7)}"
                    instructions.append(f"mov {dst}, {src}")
                    pos += 3
                    continue
                return None
            if byte == 0x83 and remaining >= 4:  # add/sub rsp, imm8
                modrm = data[pos + 2]
                if modrm & 0xC7 == 0xC4:
                    operation = {0: "add", 5: "sub", 7: "cmp"}.get((modrm >> 3) & 7)
                    if operation:
                        reg = "rsp" if not (rex & 0x01) else "r12"
                        instructions.append(f"{operation} {reg}, {data[pos + 3]:#x}")
                        pos += 4
                        continue
                return None
            if byte == 0xFF and remaining >= 3 and 0xD0 <= data[pos + 2] <= 0xD7:
                instructions.append(f"call {regs[data[pos + 2] - 0xD0]}")
                pos += 3
                continue
            return None
        if byte in range(0x58, 0x60):
            instructions.append(f"pop {regs[byte - 0x58]}")
            pos += 1
        elif byte in range(0x50, 0x58):
            instructions.append(f"push {regs[byte - 0x50]}")
            pos += 1
        elif byte == 0x90:
            instructions.append("nop")
            pos += 1
        elif byte == 0xC9:
            instructions.append("leave")
            pos += 1
        elif byte == 0x94:
            instructions.append("xchg eax, esp" if not is64 else "xchg eax, esp")
            pos += 1
        elif 0x91 <= byte <= 0x97:
            instructions.append(f"xchg eax, {regs[byte - 0x90]}")
            pos += 1
        elif byte == 0x31 and remaining >= 2:
            modrm = data[pos + 1]
            if modrm < 0xC0:
                return None
            instructions.append(
                f"xor {regs[modrm & 7]}, {regs[(modrm >> 3) & 7]}")
            pos += 2
        elif byte == 0x89 and remaining >= 2:
            modrm = data[pos + 1]
            if modrm < 0xC0:
                return None
            instructions.append(
                f"mov {regs[modrm & 7]}, {regs[(modrm >> 3) & 7]}")
            pos += 2
        elif byte == 0x8B and remaining >= 2:
            modrm = data[pos + 1]
            if modrm < 0xC0:
                return None
            instructions.append(
                f"mov {regs[(modrm >> 3) & 7]}, {regs[modrm & 7]}")
            pos += 2
        elif byte == 0x83 and remaining >= 3:
            modrm = data[pos + 1]
            if modrm & 0xC7 != 0xC4:
                return None
            operation = {0: "add", 5: "sub", 7: "cmp"}.get((modrm >> 3) & 7)
            if operation is None:
                return None
            stack = "rsp" if is64 else "esp"
            instructions.append(f"{operation} {stack}, {data[pos + 2]:#x}")
            pos += 3
        elif byte in (0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47) and not is64:
            instructions.append(f"inc {regs[byte - 0x40]}")
            pos += 1
        elif byte in (0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F) and not is64:
            instructions.append(f"dec {regs[byte - 0x48]}")
            pos += 1
        elif byte == 0xFF and remaining >= 2 and 0xD0 <= data[pos + 1] <= 0xD7:
            instructions.append(f"call {regs[data[pos + 1] - 0xD0]}")
            pos += 2
        elif byte == 0xFF and remaining >= 2 and 0xE0 <= data[pos + 1] <= 0xE7:
            instructions.append(f"jmp {regs[data[pos + 1] - 0xE0]}")
            pos += 2
        else:
            return None
    if pos != end or not instructions:
        return None
    return instructions


def find_rop_gadgets(data: bytes, arch: str = "x86_64", base: int = 0,
                     max_backwards: int = 12, limit: int = 500) -> list[dict]:
    """Find ROP gadgets by scanning backwards from return instructions.

    For ``x86``/``x86_64`` the terminators are ``ret``, ``ret imm16``,
    ``jmp reg``, ``call reg``, ``syscall; ret``, and ``int 0x80; ret``;
    preceding bytes must decode as simple gadget instructions (pop, push,
    mov, xor, add/sub rsp, leave, nop, xchg, inc/dec). For ``arm`` and
    ``aarch64`` the common return encodings are reported. Each gadget is
    ``{address, offset, instructions, bytes_hex, type}``.
    """
    data = bytes(data)
    arch = arch.lower()
    gadgets: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def record(offset: int, text: str, raw: bytes, kind: str):
        key = (offset, text)
        if key in seen:
            return
        seen.add(key)
        gadgets.append({"address": base + offset, "offset": offset,
                        "instructions": text, "bytes_hex": raw.hex(),
                        "type": kind})

    if arch in ("x86", "x86_64", "amd64", "i386"):
        is64 = arch in ("x86_64", "amd64")
        regs = _X86_REGS_64 if is64 else _X86_REGS_32
        for index, byte in enumerate(data):
            terminators = []
            if byte == 0xC3:
                terminators.append((index, index + 1, "ret", "ret"))
            elif byte == 0xC2 and index + 2 < len(data):
                imm = struct.unpack_from("<H", data, index + 1)[0]
                terminators.append((index, index + 3, f"ret {imm:#x}", "ret_imm"))
            elif byte == 0xFF and index + 1 < len(data):
                modrm = data[index + 1]
                if 0xE0 <= modrm <= 0xE7:
                    terminators.append((index, index + 2,
                                        f"jmp {regs[modrm - 0xE0]}", "jmp_reg"))
                elif 0xD0 <= modrm <= 0xD7:
                    terminators.append((index, index + 2,
                                        f"call {regs[modrm - 0xD0]}", "call_reg"))
            elif byte == 0x0F and data[index:index + 3] == b"\x0f\x05\xc3" and is64:
                terminators.append((index, index + 3, "syscall; ret", "syscall"))
            elif byte == 0xCD and data[index:index + 3] == b"\xcd\x80\xc3":
                terminators.append((index, index + 3, "int 0x80; ret", "syscall"))
            for term_start, term_end, term_text, kind in terminators:
                record(term_start, term_text, data[term_start:term_end], kind)
                for back in range(1, max_backwards + 1):
                    start = term_start - back
                    if start < 0:
                        break
                    decoded = _decode_x86_prefix(data, start, term_start, is64)
                    if decoded:
                        record(start, "; ".join(decoded + [term_text]),
                               data[start:term_end], kind)
    elif arch == "arm":
        for index in range(len(data) - 3):
            word = data[index:index + 4]
            if word == b"\x1e\xff\x2f\xe1":  # bx lr
                record(index, "bx lr", word, "ret")
            elif word[3] == 0xE8 and word[2] & 0x80 and word[1] & 0x80:
                # ldm sp!, {..., pc} (pop with pc)
                record(index, "pop {..., pc}", word, "ret")
            elif word == b"\x70\x47":  # thumb bx lr (checked loosely)
                record(index, "bx lr (thumb)", word[:2], "ret")
    elif arch in ("aarch64", "arm64"):
        for index in range(len(data) - 3):
            word = data[index:index + 4]
            if word == b"\xc0\x03\x5f\xd6":  # ret
                record(index, "ret", word, "ret")
                if index >= 4:
                    previous = data[index - 4:index]
                    value, = struct.unpack("<I", previous)
                    if value & 0xFFC07FFF == 0xA8C07BFD or \
                            (value & 0x7FC00000) == 0x28000000:
                        record(index - 4, "ldp x29, x30, [sp], #imm; ret",
                               previous + word, "ret")
    else:
        raise ValueError(f"Unsupported architecture: {arch!r}. "
                         "Use x86, x86_64, arm, or aarch64.")
    gadgets.sort(key=lambda gadget: (gadget["offset"], gadget["instructions"]))
    return gadgets[:limit]


# ---------------------------------------------------------------------------
# Shellcode encoding
# ---------------------------------------------------------------------------

def xor_encode_shellcode(data: bytes, badchars: bytes = b"\x00") -> dict:
    """Encode shellcode with a single-byte XOR key avoiding bad characters.

    Searches keys 1-255 for one where neither the key nor any encoded
    byte is in ``badchars``. Returns ``{success, key, encoded,
    encoded_hex, badchars_hex, length}``; on failure ``success`` is
    ``False`` and ``reason`` explains that a multi-byte or alphanumeric
    encoder is required.
    """
    data = bytes(data)
    bad = set(bytes(badchars))
    for key in range(1, 256):
        if key in bad:
            continue
        encoded = bytes(byte ^ key for byte in data)
        if not any(byte in bad for byte in encoded):
            return {"success": True, "key": key, "encoded": encoded,
                    "encoded_hex": encoded.hex(),
                    "badchars_hex": bytes(badchars).hex(),
                    "length": len(encoded)}
    return {"success": False, "key": None, "encoded": None,
            "encoded_hex": None, "badchars_hex": bytes(badchars).hex(),
            "length": len(data),
            "reason": "No single-byte XOR key avoids the bad characters; "
                      "use a multi-byte, additive, or alphanumeric encoder."}


# ---------------------------------------------------------------------------
# Format string helper
# ---------------------------------------------------------------------------

def format_string_leak(offset: int, count: int = 1) -> bytes:
    """Build a format string that leaks ``count`` stack slots from ``offset``."""
    if offset <= 0 or count <= 0:
        raise ValueError("offset and count must be positive.")
    return b".".join(f"%{offset + index}$p".encode() for index in range(count))


def format_string_helper(offset: int, writes=None, arch: str = "x86_64",
                         written: int = 0) -> dict:
    """Build a format-string payload for arbitrary memory writes.

    ``offset`` is the positional parameter index at which the payload
    itself appears on the stack (found with a marker such as
    ``AAAA%6$p``). ``writes`` maps addresses to values, or is a list of
    ``(address, value)`` pairs; each value is written with ``%hn``
    two-byte chunks in ascending order. ``written`` accounts for bytes
    already printed before the format string. With no writes, a single
    leak directive is produced.

    Returns ``{payload, payload_hex, length, offset, arch, chunks,
    explanation}``. The payload layout (directives, padding, then packed
    addresses) is iterated until the positional indices are stable.
    """
    if offset <= 0:
        raise ValueError("offset must be positive.")
    arch = arch.lower()
    if arch not in ("x86", "x86_64", "amd64", "i386"):
        raise ValueError(f"Unsupported architecture: {arch!r}.")
    word_size = 8 if arch in ("x86_64", "amd64") else 4
    pack = p64 if word_size == 8 else p32

    if writes is None:
        payload = format_string_leak(offset)
        return {"payload": payload, "payload_hex": payload.hex(),
                "length": len(payload), "offset": offset, "arch": arch,
                "chunks": [],
                "explanation": f"Leaks the stack value at positional "
                               f"parameter {offset}."}
    items = list(writes.items()) if isinstance(writes, dict) else list(writes)
    if not items:
        raise ValueError("writes must not be empty; pass None for a leak payload.")

    chunks = []  # (target_value_16bit, address)
    for address, value in items:
        size = max(2, ((value.bit_length() + 15) // 16) * 2)
        size = min(size, word_size)
        for index in range(0, size, 2):
            chunks.append(((value >> (8 * index)) & 0xFFFF, address + index))
    chunks.sort(key=lambda chunk: chunk[0])

    # The addresses sit after the directives, so their positional indices
    # depend on the directive length, which depends on the indices.
    # Iterate to a fixed point.
    address_slot = offset
    for _ in range(20):
        directives = b""
        printed = written
        chunk_report = []
        for index, (target, address) in enumerate(chunks):
            delta = (target - printed) % 0x10000
            if delta:
                directives += f"%{delta}c".encode()
                printed += delta
            slot = address_slot + index
            directives += f"%{slot}$hn".encode()
            chunk_report.append({"address": address, "value": target,
                                 "slot": slot, "padding": delta})
        padding = (-len(directives)) % word_size
        new_slot = offset + (len(directives) + padding) // word_size
        if new_slot == address_slot:
            break
        address_slot = new_slot
    payload = directives + b"A" * padding + b"".join(
        pack(address) for _target, address in chunks)
    return {
        "payload": payload,
        "payload_hex": payload.hex(),
        "length": len(payload),
        "offset": offset,
        "arch": arch,
        "chunks": chunk_report,
        "explanation": (
            f"Writes {len(items)} value(s) using {len(chunks)} %hn chunk(s); "
            f"addresses begin at positional parameter {address_slot}. "
            "Verify the offset with a marker leak before use."),
    }


# ---------------------------------------------------------------------------
# libc leak calculation
# ---------------------------------------------------------------------------

# Example offsets for Ubuntu glibc 2.31 (x86-64). These are provided as a
# convenience starting point only; always confirm against the target libc
# (for example with `readelf -s` or a libc database) before use.
DEFAULT_LIBC_OFFSETS = {
    "system": 0x55410,
    "puts": 0x875A0,
    "printf": 0x64E10,
    "__libc_start_main": 0x26FC0,
    "binsh": 0x1B75AA,
    "execve": 0xE62F0,
    "open": 0x110E50,
    "read": 0x111130,
    "write": 0x1111D0,
    "mprotect": 0x11B9A0,
    "one_gadget": 0xE3B01,
}


def libc_leak_calc(leak: int, symbol: str, offsets: dict | None = None,
                   adjust: int = 0) -> dict:
    """Compute the libc base and useful addresses from a leaked pointer.

    ``leak`` is the runtime address of ``symbol`` (minus ``adjust``, for
    leaks such as ``__libc_start_main+243`` pass ``adjust=243``).
    ``offsets`` maps symbol names to their offsets in the target libc;
    when omitted, :data:`DEFAULT_LIBC_OFFSETS` (Ubuntu glibc 2.31,
    x86-64) is used and flagged in the result. The base must be page
    aligned; a misaligned result indicates wrong offsets or a bad leak.
    """
    using_default = offsets is None
    table = dict(DEFAULT_LIBC_OFFSETS if using_default else offsets)
    if symbol not in table:
        raise ValueError(f"Symbol {symbol!r} is not present in the offset table. "
                         f"Known symbols: {', '.join(sorted(table))}.")
    if leak <= 0:
        raise ValueError("leak must be a positive address.")
    base = leak - adjust - table[symbol]
    addresses = {name: base + offset for name, offset in sorted(table.items())}
    aligned = base % 0x1000 == 0
    result = {
        "libc_base": base,
        "leak": leak,
        "symbol": symbol,
        "symbol_offset": table[symbol],
        "adjust": adjust,
        "base_page_aligned": aligned,
        "addresses": addresses,
        "offsets_source": "built-in example table (Ubuntu glibc 2.31 x86-64); "
                          "verify against the target libc" if using_default
                          else "caller-supplied",
    }
    if not aligned:
        result["warning"] = ("Computed libc base is not page aligned; the leak "
                             "or the offsets are probably incorrect.")
    if base < 0:
        result["warning"] = "Computed libc base is negative; check the leak."
    return result
