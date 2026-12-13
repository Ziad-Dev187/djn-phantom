"""Crypto & Encoding Lab: chained decoding, hash ID, XOR, RSA, JWT."""
from __future__ import annotations

import base64
import binascii
import json
import math
import re
import secrets
import time
import urllib.parse

FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")
_EN_FREQ = {"e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7, "s": 6.3,
            "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "u": 2.8, "c": 2.8, "m": 2.4,
            "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5, "v": 1.0,
            "k": 0.8, "j": 0.15, "x": 0.15, "q": 0.1, "z": 0.07, " ": 13.0}


_KNOWN_FLAG_PREFIXES = ("flag", "ctf", "htb", "picoctf", "thm", "key", "secret")


def plaintext_score(text: str) -> float:
    """Score how likely text is readable English/a flag (higher is better)."""
    if not text:
        return -100.0
    printable = sum(1 for ch in text if ch.isprintable() and ch not in "\x0b\x0c")
    ratio = printable / len(text)
    if ratio < 0.95:
        return -50.0 * (1 - ratio)
    score = sum(_EN_FREQ.get(ch.lower(), 0.1 if ch.isalnum() else 0.5) for ch in text)
    score = score / max(len(text), 1)
    # Penalise characters that rarely appear in real plaintext.
    odd = sum(1 for ch in text if ch in "`~^|\\<>@$%*+=[]")
    score -= 3.0 * odd / len(text)
    upper = sum(1 for ch in text if ch.isupper())
    score -= 1.5 * upper / len(text)
    common = (" the ", " and ", "flag", "ctf", "http", "password", "secret", "hello",
              "congrat", "you ", "this ", "is ", "key", "single", "byte")
    low = " " + text.lower() + " "
    score += sum(2.0 for w in common if w in low)
    match = FLAG_RE.search(text)
    if match:
        prefix = match.group(0).split("{")[0].lower()
        score += 100.0 if prefix in _KNOWN_FLAG_PREFIXES else 15.0
    return score


def _printable_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    ratio = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / len(text)
    return text if ratio >= 0.95 else None


def _try_base64(text: str) -> str | None:
    s = re.sub(r"\s+", "", text.strip())
    if len(s) < 8 or len(s) % 4 == 1:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        return None
    if not re.search(r"[A-Za-z]", s):
        return None
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None
    out = _printable_text(raw)
    if out and out != text:
        # avoid decoding ordinary English words into accidental readable junk
        if plaintext_score(out) > 0.5:
            return out
    return None


def _try_base32(text: str) -> str | None:
    s = re.sub(r"\s+", "", text.strip()).upper()
    if len(s) < 16 or not re.fullmatch(r"[A-Z2-7=]+", s):
        return None
    padded = s + "=" * (-len(s) % 8)
    try:
        raw = base64.b32decode(padded)
    except (binascii.Error, ValueError):
        return None
    return _printable_text(raw)


def _try_hex(text: str) -> str | None:
    s = re.sub(r"[\s:]", "", text.strip())
    if s.lower().startswith("0x"):
        s = s[2:]
    if len(s) < 8 or len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return None
    return _printable_text(raw)


def _caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _candidates(text: str) -> list[tuple[str, str]]:
    cands: list[tuple[str, str]] = []
    for name, fn in (("base64", _try_base64), ("base32", _try_base32), ("hex", _try_hex)):
        out = fn(text)
        if out:
            cands.append((name, out))
    if "%" in text:
        out = urllib.parse.unquote(text)
        if out != text:
            cands.append(("url-decode", out))
    # Caesar: best shift only if it clearly improves the score
    base_score = plaintext_score(text)
    best = None
    for shift in range(1, 26):
        out = _caesar(text, shift)
        score = plaintext_score(out)
        if best is None or score > best[0]:
            best = (score, shift, out)
    if best and best[0] > base_score + 1.5 and any(c.isalpha() for c in text):
        label = "rot13" if best[1] == 13 else f"caesar-{best[1]}"
        cands.append((label, best[2]))
    rev = text[::-1]
    if plaintext_score(rev) > base_score + 1.5:
        cands.append(("reverse", rev))
    return cands


def decode_chain(text: str, max_depth: int = 6) -> dict:
    """Automatic chained decoding showing every layer; BFS for the best path."""
    text = (text or "").strip()
    if not text:
        raise ValueError("Text is empty")
    # (current text, steps)
    frontier = [(text, [])]
    seen = {text}
    best_text, best_steps = text, []
    best_score = plaintext_score(text)
    for _ in range(max_depth):
        next_frontier = []
        for current, steps in frontier:
            for method, out in _candidates(current):
                if out in seen:
                    continue
                seen.add(out)
                new_steps = steps + [{"method": method, "result": out}]
                score = plaintext_score(out)
                if score > best_score or FLAG_RE.search(out):
                    best_text, best_steps, best_score = out, new_steps, max(score, best_score)
                next_frontier.append((out, new_steps))
        if not next_frontier or FLAG_RE.search(best_text):
            break
        frontier = next_frontier[:20]
    return {
        "input": text,
        "steps": best_steps,
        "result": best_text,
        "flag_found": bool(FLAG_RE.search(best_text)),
        "score": round(best_score, 3),
    }


# ---------- hash identification ----------
_HASH_BY_HEX_LEN = {
    32: [("MD5", 0, "raw-md5"), ("NTLM", 1000, "nt")],
    40: [("SHA-1", 100, "raw-sha1"), ("RIPEMD-160", 6000, "ripemd-160")],
    56: [("SHA-224", 1300, "raw-sha224")],
    64: [("SHA-256", 1400, "raw-sha256"), ("SHA3-256", 17400, "raw-sha3")],
    96: [("SHA-384", 10800, "raw-sha384")],
    128: [("SHA-512", 1700, "raw-sha512"), ("SHA3-512", 17600, "raw-sha3")],
}
_HASH_PREFIXES = [
    (re.compile(r"^\$2[aby]\$\d{2}\$"), "bcrypt", 3200, "bcrypt"),
    (re.compile(r"^\$6\$"), "SHA-512 crypt (Linux shadow)", 1800, "sha512crypt"),
    (re.compile(r"^\$5\$"), "SHA-256 crypt", 7400, "sha256crypt"),
    (re.compile(r"^\$1\$"), "MD5 crypt", 500, "md5crypt"),
    (re.compile(r"^\$argon2"), "Argon2", 8900, "argon2"),
    (re.compile(r"^\$krb5"), "Kerberos", 13100, "krb5tgs"),
    (re.compile(r"^\*"), "MySQL 4.1+", 300, "mysql-sha1"),
]


def hash_id(value: str) -> dict:
    value = (value or "").strip()
    if not value:
        raise ValueError("Hash is empty")
    candidates = []
    for pattern, name, mode, john in _HASH_PREFIXES:
        if pattern.search(value):
            candidates.append({"name": name, "hashcat_mode": mode, "john_format": john,
                               "confidence": "high"})
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in _HASH_BY_HEX_LEN:
        for name, mode, john in _HASH_BY_HEX_LEN[len(value)]:
            candidates.append({"name": name, "hashcat_mode": mode, "john_format": john,
                               "confidence": "medium" if len(_HASH_BY_HEX_LEN[len(value)]) > 1
                               else "high"})
    if not candidates and re.fullmatch(r"[A-Za-z0-9+/=]{20,}", value):
        candidates.append({"name": "Possibly Base64 or a salted hash", "hashcat_mode": None,
                           "john_format": None, "confidence": "low"})
    commands = []
    for c in candidates[:3]:
        if c["hashcat_mode"] is not None:
            commands.append(
                f"hashcat -m {c['hashcat_mode']} hash.txt /usr/share/wordlists/rockyou.txt")
        if c["john_format"]:
            commands.append(f"john --format={c['john_format']} --wordlist=/usr/share/wordlists/rockyou.txt hash.txt")
    return {"input": value, "length": len(value), "candidates": candidates,
            "suggested_commands": commands}


# ---------- XOR ----------
def xor_bruteforce(data: bytes, top: int = 10) -> list[dict]:
    if not data:
        raise ValueError("Data is empty")
    results = []
    for key in range(256):
        raw = bytes(b ^ key for b in data)
        text = _printable_text(raw)
        if text is None:
            continue
        results.append({"key": key, "key_hex": hex(key),
                        "key_char": chr(key) if 32 <= key < 127 else "",
                        "score": round(plaintext_score(text), 3), "result": text})
    results.sort(key=lambda r: r["score"], reverse=True)
    return results[:top]


def xor_with_key(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key is empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def parse_bytes_input(text: str, encoding: str = "auto") -> bytes:
    text = (text or "").strip()
    if encoding == "hex" or (encoding == "auto" and re.fullmatch(r"(0x)?[0-9a-fA-F\s]+", text)
                              and len(re.sub(r"\s", "", text)) % 2 == 0
                              and len(text) >= 4 and re.search(r"[0-9]", text)):
        s = re.sub(r"[\s:]", "", text)
        if s.lower().startswith("0x"):
            s = s[2:]
        return bytes.fromhex(s)
    if encoding == "base64":
        return base64.b64decode(text + "=" * (-len(text) % 4))
    return text.encode("utf-8")


# ---------- RSA ----------
def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _pollard_rho(n: int, timeout: float = 10.0) -> int | None:
    if n % 2 == 0:
        return 2
    start = time.time()
    while time.time() - start < timeout:
        x = secrets.randbelow(n - 2) + 2
        y = x
        c = secrets.randbelow(n - 2) + 1
        d = 1
        while d == 1:
            x = (pow(x, 2, n) + c) % n
            y = (pow(y, 2, n) + c) % n
            y = (pow(y, 2, n) + c) % n
            d = math.gcd(abs(x - y), n)
            if time.time() - start >= timeout:
                return None
        if d != n:
            return d
    return None


def factorize(n: int, timeout: float = 10.0) -> list[int]:
    """Factorization: trial division then Pollard rho (small/medium factors)."""
    if n < 2:
        return []
    factors: list[int] = []
    d = 2
    while d * d <= n and d <= 100_000:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1 if d == 2 else 2
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if m == 1:
            continue
        if _is_probable_prime(m):
            factors.append(m)
            continue
        div = _pollard_rho(m, timeout=timeout)
        if div is None:
            factors.append(m)  # not factored within the time budget
            continue
        stack.append(div)
        stack.append(m // div)
    return sorted(factors)


def _int_to_bytes(m: int) -> bytes:
    if m == 0:
        return b"\x00"
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def _integer_nth_root(x: int, n: int) -> int | None:
    if x < 0:
        return None
    lo, hi = 0, max(1, int(round(x ** (1.0 / n))) + 2) if x < 10**18 else 1 << (x.bit_length() // n + 2)
    while lo <= hi:
        mid = (lo + hi) // 2
        val = pow(mid, n)
        if val == x:
            return mid
        if val < x:
            lo = mid + 1
        else:
            hi = mid - 1
    return None


def rsa_decrypt(n: int, e: int, c: int, p: int | None = None, q: int | None = None,
                d: int | None = None) -> dict:
    if n <= 0 or e <= 0 or c < 0:
        raise ValueError("Invalid RSA values")
    method = None
    factors = None
    if d is None:
        if p and q:
            method = "given p,q"
        else:
            # small exponent without wraparound
            if e <= 17:
                root = _integer_nth_root(c, e)
                if root is not None and pow(root, e) == c and c < n:
                    raw = _int_to_bytes(root)
                    return {"method": "small-exponent root (no wraparound)", "m": root,
                            "plaintext": _printable_text(raw) or raw.hex(),
                            "plaintext_hex": raw.hex(), "factors": None, "d": None}
            factors = factorize(n)
            primes = [f for f in factors if _is_probable_prime(f)]
            if len(primes) == 2 and primes[0] * primes[1] == n:
                p, q = primes
                method = "factored n"
            else:
                return {"method": None, "m": None, "plaintext": None,
                        "factors": factors,
                        "error": "Could not factor n in time - provide p and q, or d"}
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
    else:
        method = "given d"
    m = pow(c, d, n)
    raw = _int_to_bytes(m)
    return {"method": method, "m": m, "d": d, "p": p, "q": q, "factors": factors,
            "plaintext": _printable_text(raw) or raw.hex(), "plaintext_hex": raw.hex()}


# ---------- JWT ----------
def _b64url_decode(segment: str) -> bytes:
    segment = segment.strip()
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def jwt_decode(token: str) -> dict:
    token = (token or "").strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have 3 dot-separated parts")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as exc:
        raise ValueError(f"Could not decode JWT: {exc}") from exc
    warnings = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        warnings.append("alg=none: unsigned - a vulnerability if the server accepts it")
    if alg.startswith("hs"):
        warnings.append("HMAC: try cracking a weak secret with hashcat -m 16500")
    if not parts[2]:
        warnings.append("Signature is empty")
    exp = payload.get("exp")
    expired = None
    if isinstance(exp, (int, float)):
        expired = exp < time.time()
        if expired:
            warnings.append("Token expired (exp in the past)")
    return {"header": header, "payload": payload,
            "signature_present": bool(parts[2]), "expired": expired,
            "warnings": warnings,
            "checklist": ["Try alg=none and dropping the signature", "Crack a weak HMAC secret",
                             "kid injection (path/SQLi)", "RS256 -> HS256 confusion with the public key",
                             "Tamper claims such as role/admin/id and test IDOR"]}
