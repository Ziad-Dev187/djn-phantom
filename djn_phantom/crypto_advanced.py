"""Advanced cryptography laboratory for Djn Phantom.

Formal, local-only educational implementations using the Python standard
library only. The module covers RSA attacks (Wiener, Hastad broadcast,
common-factor batch GCD, Franklin-Reiter related messages), a pure-Python
AES-128 implementation used by local CBC/ECB laboratories (padding oracle,
ECB cut-and-paste, CBC bit flipping), and MD5/SHA-1 length extension.

All dictionary results are JSON-serializable: byte values are represented
as hexadecimal (and, where printable, text) fields. Laboratory objects
hold key material in memory only and never perform network access.
"""
from __future__ import annotations

import hashlib
import math
import secrets
import struct

# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------

def _int_to_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("Cannot encode a negative integer as bytes.")
    if value == 0:
        return b"\x00"
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _printable_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    ratio = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / len(text)
    return text if ratio >= 0.95 else None


def _message_fields(m: int) -> dict:
    raw = _int_to_bytes(m)
    return {"m": m, "message_hex": raw.hex(), "message_text": _printable_text(raw)}


def integer_nth_root(value: int, degree: int) -> int | None:
    """Return the exact integer ``degree``-th root of ``value`` or None."""
    if degree <= 0:
        raise ValueError("Root degree must be positive.")
    if value < 0:
        return None
    if value in (0, 1) or degree == 1:
        return value
    # Newton iteration from an overestimate.
    x = 1 << ((value.bit_length() + degree - 1) // degree + 1)
    while True:
        y = ((degree - 1) * x + value // pow(x, degree - 1)) // degree
        if y >= x:
            break
        x = y
    for candidate in (x - 1, x, x + 1):
        if candidate >= 0 and pow(candidate, degree) == value:
            return candidate
    return None


# ---------------------------------------------------------------------------
# RSA: Wiener attack (small private exponent)
# ---------------------------------------------------------------------------

def continued_fraction(numerator: int, denominator: int) -> list[int]:
    """Terms of the continued-fraction expansion of numerator/denominator."""
    if denominator == 0:
        raise ValueError("Denominator must not be zero.")
    terms: list[int] = []
    a, b = numerator, denominator
    while b:
        q = a // b
        terms.append(q)
        a, b = b, a - q * b
    return terms


def convergents(terms: list[int]) -> list[tuple[int, int]]:
    """Convergents (numerator, denominator) for continued-fraction terms."""
    result: list[tuple[int, int]] = []
    num_prev, num = 0, 1
    den_prev, den = 1, 0
    for term in terms:
        num_prev, num = num, term * num + num_prev
        den_prev, den = den, term * den + den_prev
        result.append((num, den))
    return result


def rsa_wiener(n: int, e: int, c: int | None = None) -> dict:
    """Wiener attack: recover a small RSA private exponent ``d``.

    The attack succeeds when ``d`` is small relative to ``n`` (classically
    ``d < n**0.25 / 3``). Returns a clear not-vulnerable result otherwise.
    When ``c`` is supplied and recovery succeeds, the plaintext is included.
    """
    if n <= 1 or e <= 0:
        raise ValueError("Invalid RSA public key values.")
    base = {"attack": "wiener", "vulnerable": False, "d": None, "p": None,
            "q": None, "plaintext_hex": None, "plaintext_text": None}
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1  # p + q
        discriminant = s * s - 4 * n
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root != discriminant or (s + root) % 2 != 0:
            continue
        p, q = (s + root) // 2, (s - root) // 2
        if p <= 1 or q <= 1 or p * q != n:
            continue
        result = {**base, "vulnerable": True, "d": d,
                  "p": min(p, q), "q": max(p, q),
                  "detail": "Small private exponent recovered from a "
                            "continued-fraction convergent of e/n."}
        if c is not None:
            raw = _int_to_bytes(pow(c, d, n))
            result["plaintext_hex"] = raw.hex()
            result["plaintext_text"] = _printable_text(raw)
        return result
    base["detail"] = ("No convergent of e/n yielded a factorisation; the "
                      "private exponent is not small enough for the Wiener "
                      "attack (or the key is not vulnerable to it).")
    return base


# ---------------------------------------------------------------------------
# RSA: Hastad broadcast attack
# ---------------------------------------------------------------------------

def _crt(residues: list[int], moduli: list[int]) -> int:
    """Chinese Remainder Theorem for pairwise coprime moduli."""
    x, product = 0, 1
    for residue, modulus in zip(residues, moduli):
        if math.gcd(product, modulus) != 1:
            raise ValueError("Moduli are not pairwise coprime; CRT does not apply.")
        # Solve x + product*t = residue (mod modulus).
        t = ((residue - x) * pow(product, -1, modulus)) % modulus
        x += product * t
        product *= modulus
        x %= product
    return x


def rsa_hastad(pairs: list[tuple[int, int]], e: int) -> dict:
    """Hastad broadcast attack.

    ``pairs`` is a list of ``(n, c)`` for the same message encrypted under
    ``e`` (or more) pairwise coprime moduli with the same small exponent
    and no padding. CRT recombines the ciphertexts into ``m**e`` over the
    integers, and an exact integer e-th root recovers ``m``.
    """
    if e <= 0:
        raise ValueError("Exponent must be positive.")
    if len(pairs) < e:
        return {"attack": "hastad", "success": False,
                "detail": f"At least {e} ciphertexts are required for "
                          f"exponent {e}; {len(pairs)} supplied."}
    moduli = [int(n) for n, _ in pairs]
    residues = [int(c) % int(n) for n, c in pairs]
    try:
        combined = _crt(residues, moduli)
    except ValueError as exc:
        return {"attack": "hastad", "success": False, "detail": str(exc)}
    m = integer_nth_root(combined, e)
    if m is None or any(pow(m, e, n) != c % n for n, c in pairs):
        return {"attack": "hastad", "success": False,
                "detail": "CRT combination is not an exact e-th power; the "
                          "ciphertexts may use padding, different messages, "
                          "or too few moduli."}
    return {"attack": "hastad", "success": True, **_message_fields(m),
            "detail": "Message recovered by CRT and exact integer root."}


# ---------------------------------------------------------------------------
# RSA: common-factor (batch GCD) attack
# ---------------------------------------------------------------------------

def rsa_common_factor(moduli: list[int]) -> list[dict]:
    """Batch GCD: find moduli that share a prime factor.

    Uses the product trick: for each modulus ``n_i`` compute
    ``gcd(n_i, (P mod n_i**2) // n_i)`` where ``P`` is the product of all
    moduli. A result strictly between 1 and ``n_i`` is a shared prime. If
    the result equals ``n_i`` (both primes shared, or a duplicate modulus),
    a pairwise refinement identifies the shared factor where possible.
    """
    moduli = [int(n) for n in moduli]
    if any(n <= 1 for n in moduli):
        raise ValueError("All moduli must be greater than 1.")
    if not moduli:
        return []
    product = 1
    for n in moduli:
        product *= n
    results: list[dict] = []
    for index, n in enumerate(moduli):
        g = math.gcd(n, (product % (n * n)) // n)
        factor = None
        if 1 < g < n:
            factor = g
        elif g == n:
            # Pairwise refinement: both primes may be shared with different
            # moduli, or this modulus may be duplicated.
            for other_index, other in enumerate(moduli):
                if other_index == index:
                    continue
                pair_gcd = math.gcd(n, other)
                if 1 < pair_gcd < n:
                    factor = pair_gcd
                    break
        results.append({
            "index": index, "n": n, "vulnerable": factor is not None,
            "factor": factor,
            "cofactor": (n // factor) if factor else None,
            "detail": ("Shared prime factor recovered by batch GCD."
                       if factor else
                       "No shared factor found among the supplied moduli."),
        })
    return results


# ---------------------------------------------------------------------------
# RSA: Franklin-Reiter related-message attack
# ---------------------------------------------------------------------------

def _poly_trim(poly: list[int], n: int) -> list[int]:
    poly = [coef % n for coef in poly]
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly


def _poly_degree(poly: list[int]) -> int:
    degree = len(poly) - 1
    while degree > 0 and poly[degree] == 0:
        degree -= 1
    return degree if poly[degree] != 0 else -1


def _poly_divmod(dividend: list[int], divisor: list[int], n: int) -> tuple[list[int], list[int]]:
    """Polynomial division over Z_n; divisor leading coefficient must be a unit."""
    divisor = _poly_trim(divisor, n)
    deg_divisor = _poly_degree(divisor)
    if deg_divisor < 0:
        raise ZeroDivisionError("Division by the zero polynomial.")
    lead = divisor[deg_divisor]
    if math.gcd(lead, n) != 1:
        raise ValueError("Leading coefficient is not invertible modulo n.")
    lead_inv = pow(lead, -1, n)
    remainder = _poly_trim(list(dividend), n)
    quotient = [0] * max(1, len(remainder) - deg_divisor)
    while _poly_degree(remainder) >= deg_divisor and _poly_degree(remainder) >= 0:
        deg_rem = _poly_degree(remainder)
        shift = deg_rem - deg_divisor
        coef = remainder[deg_rem] * lead_inv % n
        if shift >= len(quotient):
            quotient.extend([0] * (shift - len(quotient) + 1))
        quotient[shift] = coef
        for i in range(deg_divisor + 1):
            remainder[shift + i] = (remainder[shift + i] - coef * divisor[i]) % n
        remainder = _poly_trim(remainder, n)
        if _poly_degree(remainder) < 0:
            break
    return _poly_trim(quotient, n), _poly_trim(remainder, n)


def _poly_gcd(first: list[int], second: list[int], n: int) -> list[int]:
    a, b = _poly_trim(first, n), _poly_trim(second, n)
    while _poly_degree(b) > 0:
        _, remainder = _poly_divmod(a, b, n)
        a, b = b, remainder
    return a


def _poly_expand_linear_power(a: int, b: int, e: int, n: int) -> list[int]:
    """Coefficients (low to high) of (a*x + b)**e over Z_n."""
    coeffs = [0] * (e + 1)
    for i in range(e + 1):
        coeffs[i] = math.comb(e, i) * pow(a, i, n) * pow(b, e - i, n) % n
    return coeffs


def rsa_franklin_reiter(n: int, e: int, c1: int, c2: int, a: int, b: int) -> dict:
    """Franklin-Reiter related-message attack.

    Given ``c1 = m1**e mod n`` and ``c2 = m2**e mod n`` with the known
    linear relation ``m2 = a*m1 + b``, compute the polynomial GCD of
    ``x**e - c1`` and ``(a*x + b)**e - c2`` over Z_n. For small ``e``
    (the implementation is exercised and guaranteed for ``e = 3`` and
    works for other small exponents when every leading coefficient met
    during the Euclidean algorithm is invertible modulo ``n``, which
    holds in particular when ``gcd(a, n) = 1``) the GCD is linear and
    yields ``m1`` directly. Larger exponents are attempted with the same
    algorithm but are not guaranteed: polynomial arithmetic over the
    composite ring Z_n can encounter non-invertible leading coefficients,
    in which case a clear failure result is returned.
    """
    base = {"attack": "franklin_reiter", "success": False, "m1": None,
            "m2": None, "message_hex": None, "message_text": None}
    if n <= 1 or e <= 0:
        raise ValueError("Invalid RSA values.")
    f1 = [(-c1) % n] + [0] * (e - 1) + [1]
    f2 = _poly_expand_linear_power(a % n, b % n, e, n)
    f2[0] = (f2[0] - c2) % n
    try:
        gcd_poly = _poly_gcd(f1, f2, n)
    except (ValueError, ZeroDivisionError) as exc:
        return {**base, "detail": f"Polynomial GCD failed: {exc}"}
    if _poly_degree(gcd_poly) != 1:
        return {**base, "detail": "Polynomial GCD is not linear; the "
                                  "messages may not satisfy the stated "
                                  "relation, or the exponent is too large."}
    constant, linear = gcd_poly[0] % n, gcd_poly[1] % n
    if math.gcd(linear, n) != 1:
        return {**base, "detail": "Linear GCD coefficient is not invertible "
                                  "modulo n; recovery is not unique by this method."}
    m1 = (-constant * pow(linear, -1, n)) % n
    m2 = (a * m1 + b) % n
    if pow(m1, e, n) != c1 % n or pow(m2, e, n) != c2 % n:
        return {**base, "detail": "Recovered candidate does not verify "
                                  "against both ciphertexts."}
    fields = _message_fields(m1)
    return {**base, "success": True, "m1": m1, "m2": m2,
            "message_hex": fields["message_hex"],
            "message_text": fields["message_text"],
            "detail": "Related messages recovered by polynomial GCD over Z_n."}


# ---------------------------------------------------------------------------
# Pure-Python AES-128 (FIPS-197), CBC/ECB modes, PKCS#7 padding
# ---------------------------------------------------------------------------

def _gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = []
    for value in range(256):
        inverse = 0
        if value:
            for candidate in range(1, 256):
                if _gf_mul(value, candidate) == 1:
                    inverse = candidate
                    break
        transformed = inverse
        for shift in (1, 2, 3, 4):
            transformed ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox.append((transformed ^ 0x63) & 0xFF)
    inv_sbox = [0] * 256
    for index, value in enumerate(sbox):
        inv_sbox[value] = index
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sboxes()
_MUL = {factor: [_gf_mul(value, factor) for value in range(256)]
        for factor in (2, 3, 9, 11, 13, 14)}
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
BLOCK_SIZE = 16


class AES128:
    """Pure-Python AES-128 block cipher (encryption and decryption).

    Provided for local laboratory use and instruction. It is not
    constant-time and must not be used to protect production data.
    """

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("AES-128 key must be exactly 16 bytes.")
        words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
        for i in range(4, 44):
            temp = list(words[i - 1])
            if i % 4 == 0:
                temp = [_SBOX[temp[1]] ^ _RCON[i // 4 - 1],
                        _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
        # Round keys flattened in state order (column-major).
        self._round_keys = [
            [words[round_no * 4 + col][row] for col in range(4) for row in range(4)]
            for round_no in range(11)
        ]

    @staticmethod
    def _add_round_key(state: list[int], round_key: list[int]) -> None:
        for i in range(16):
            state[i] ^= round_key[i]

    @staticmethod
    def _shift_rows(state: list[int]) -> list[int]:
        return [state[((col + row) % 4) * 4 + row]
                for col in range(4) for row in range(4)]

    @staticmethod
    def _inv_shift_rows(state: list[int]) -> list[int]:
        return [state[((col - row) % 4) * 4 + row]
                for col in range(4) for row in range(4)]

    @staticmethod
    def _mix_columns(state: list[int]) -> None:
        mul2, mul3 = _MUL[2], _MUL[3]
        for col in range(4):
            i = col * 4
            a, b, c, d = state[i:i + 4]
            state[i] = mul2[a] ^ mul3[b] ^ c ^ d
            state[i + 1] = a ^ mul2[b] ^ mul3[c] ^ d
            state[i + 2] = a ^ b ^ mul2[c] ^ mul3[d]
            state[i + 3] = mul3[a] ^ b ^ c ^ mul2[d]

    @staticmethod
    def _inv_mix_columns(state: list[int]) -> None:
        mul9, mul11, mul13, mul14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
        for col in range(4):
            i = col * 4
            a, b, c, d = state[i:i + 4]
            state[i] = mul14[a] ^ mul11[b] ^ mul13[c] ^ mul9[d]
            state[i + 1] = mul9[a] ^ mul14[b] ^ mul11[c] ^ mul13[d]
            state[i + 2] = mul13[a] ^ mul9[b] ^ mul14[c] ^ mul11[d]
            state[i + 3] = mul11[a] ^ mul13[b] ^ mul9[c] ^ mul14[d]

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Block must be exactly 16 bytes.")
        state = list(block)
        self._add_round_key(state, self._round_keys[0])
        for round_no in range(1, 10):
            state = [_SBOX[value] for value in state]
            state = self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self._round_keys[round_no])
        state = [_SBOX[value] for value in state]
        state = self._shift_rows(state)
        self._add_round_key(state, self._round_keys[10])
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Block must be exactly 16 bytes.")
        state = list(block)
        self._add_round_key(state, self._round_keys[10])
        for round_no in range(9, 0, -1):
            state = self._inv_shift_rows(state)
            state = [_INV_SBOX[value] for value in state]
            self._add_round_key(state, self._round_keys[round_no])
            self._inv_mix_columns(state)
        state = self._inv_shift_rows(state)
        state = [_INV_SBOX[value] for value in state]
        self._add_round_key(state, self._round_keys[0])
        return bytes(state)


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Padded data length is not a multiple of the block size.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or pad_len > len(data):
        raise ValueError("Invalid PKCS#7 padding length.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding bytes.")
    return data[:-pad_len]


def _xor_bytes(first: bytes, second: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(first, second))


def aes_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    cipher = AES128(key)
    padded = pkcs7_pad(plaintext)
    return b"".join(cipher.encrypt_block(padded[i:i + 16])
                    for i in range(0, len(padded), 16))


def aes_ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length is not a multiple of 16.")
    cipher = AES128(key)
    padded = b"".join(cipher.decrypt_block(ciphertext[i:i + 16])
                      for i in range(0, len(ciphertext), 16))
    return pkcs7_unpad(padded)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV must be exactly 16 bytes.")
    cipher = AES128(key)
    padded = pkcs7_pad(plaintext)
    previous, blocks = iv, []
    for i in range(0, len(padded), 16):
        previous = cipher.encrypt_block(_xor_bytes(padded[i:i + 16], previous))
        blocks.append(previous)
    return b"".join(blocks)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV must be exactly 16 bytes.")
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length is not a multiple of 16.")
    cipher = AES128(key)
    previous, blocks = iv, []
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        blocks.append(_xor_bytes(cipher.decrypt_block(block), previous))
        previous = block
    return pkcs7_unpad(b"".join(blocks))


# ---------------------------------------------------------------------------
# Local laboratory: CBC padding oracle
# ---------------------------------------------------------------------------

PADDING_ORACLE_STEPS = [
    "The laboratory encrypts a known-format plaintext with AES-128-CBC and "
    "PKCS#7 padding under a key that is not exposed to the attacker.",
    "The oracle answers only whether the padding of a submitted "
    "(IV, ciphertext) pair is valid; it reveals nothing else.",
    "For the final byte of a block, vary the last byte of the preceding "
    "block (or IV) until the oracle accepts: at that point the decrypted "
    "final byte is 0x01, which reveals the intermediate decryption byte.",
    "Fix the recovered tail to the next padding value (0x02 0x02, then "
    "0x03 0x03 0x03, and so on) and repeat leftwards to recover the whole "
    "block, then proceed to the preceding block.",
    "Remove PKCS#7 padding from the recovered plaintext. The defence is "
    "authenticated encryption (for example AES-GCM) or encrypt-then-MAC, "
    "with a single indistinguishable error for all failures.",
]


class LabOracle:
    """Local AES-128-CBC padding-oracle laboratory.

    The key is held by the laboratory and is not exposed through the
    public attributes. ``query(iv, ciphertext)`` returns True exactly when
    decryption yields valid PKCS#7 padding.
    """

    def __init__(self, plaintext: bytes | str, key: bytes | None = None,
                 iv: bytes | None = None):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        self._key = key if key is not None else secrets.token_bytes(16)
        self.iv = iv if iv is not None else secrets.token_bytes(16)
        if len(self._key) != 16 or len(self.iv) != 16:
            raise ValueError("Key and IV must each be exactly 16 bytes.")
        self.ciphertext = aes_cbc_encrypt(self._key, self.iv, plaintext)
        self.queries = 0

    def query(self, iv: bytes, ciphertext: bytes) -> bool:
        self.queries += 1
        try:
            aes_cbc_decrypt(self._key, iv, ciphertext)
        except ValueError:
            return False
        return True

    __call__ = query

    def guidance(self) -> list[str]:
        return list(PADDING_ORACLE_STEPS)

    def info(self) -> dict:
        """JSON-serializable description (no key, no oracle callable)."""
        return {"iv_hex": self.iv.hex(),
                "ciphertext_hex": self.ciphertext.hex(),
                "block_size": BLOCK_SIZE,
                "blocks": len(self.ciphertext) // BLOCK_SIZE,
                "queries": self.queries,
                "steps": self.guidance()}


# Descriptive alias requested by the laboratory specification.
PaddingOracleLab = LabOracle


def make_lab_oracle(plaintext: bytes | str, key: bytes | None = None,
                    iv: bytes | None = None) -> LabOracle:
    """Create a local padding-oracle laboratory instance."""
    return LabOracle(plaintext, key=key, iv=iv)


def padding_oracle_attack(oracle, iv: bytes, ciphertext: bytes,
                          block_size: int = BLOCK_SIZE,
                          max_queries: int | None = None) -> dict:
    """Recover CBC plaintext using only a padding-validity oracle.

    ``oracle`` may be a :class:`LabOracle` (its ``query`` method is used)
    or any callable ``oracle(iv, ciphertext) -> bool``. Returns the
    recovered plaintext (padding removed) and the number of queries used.
    """
    if block_size != BLOCK_SIZE:
        raise ValueError("This laboratory attack supports a 16-byte block size.")
    if not ciphertext or len(ciphertext) % block_size != 0:
        raise ValueError("Ciphertext length is not a multiple of the block size.")
    if len(iv) != block_size:
        raise ValueError("IV length does not match the block size.")
    query_fn = oracle.query if hasattr(oracle, "query") else oracle
    queries = 0

    def ask(crafted_prev: bytes, block: bytes) -> bool:
        nonlocal queries
        if max_queries is not None and queries >= max_queries:
            raise RuntimeError("Padding-oracle query budget exhausted.")
        queries += 1
        return bool(query_fn(crafted_prev, block))

    recovered = bytearray()
    blocks = [ciphertext[i:i + block_size]
              for i in range(0, len(ciphertext), block_size)]
    for block_index, block in enumerate(blocks):
        previous = iv if block_index == 0 else blocks[block_index - 1]
        intermediate = bytearray(block_size)
        plain_block = bytearray(block_size)
        for position in range(block_size - 1, -1, -1):
            pad_len = block_size - position
            crafted = bytearray(previous)
            for tail in range(position + 1, block_size):
                crafted[tail] = intermediate[tail] ^ pad_len
            found = False
            for guess in range(256):
                crafted[position] = guess
                if not ask(bytes(crafted), block):
                    continue
                if pad_len == 1:
                    # Disambiguate a genuine 0x01 ending from the original
                    # longer padding: perturbing the preceding byte must
                    # keep a genuine 0x01 valid and break longer padding.
                    probe = bytearray(crafted)
                    probe[position - 1] ^= 0xFF
                    if not ask(bytes(probe), block):
                        continue
                intermediate[position] = guess ^ pad_len
                plain_block[position] = intermediate[position] ^ previous[position]
                found = True
                break
            if not found:
                return {"attack": "padding_oracle", "success": False,
                        "queries": queries,
                        "detail": "No guess produced valid padding; the "
                                  "oracle may not be a CBC padding oracle."}
        recovered.extend(plain_block)
    try:
        plaintext = pkcs7_unpad(bytes(recovered), block_size)
    except ValueError:
        plaintext = bytes(recovered)
    return {"attack": "padding_oracle", "success": True,
            "plaintext_hex": plaintext.hex(),
            "plaintext_text": _printable_text(plaintext),
            "queries": queries,
            "detail": "Plaintext recovered from padding-validity answers only."}


# ---------------------------------------------------------------------------
# Local laboratory: ECB cut-and-paste
# ---------------------------------------------------------------------------

ECB_STEPS = [
    "The laboratory encrypts profiles of the form "
    "email=<email>&uid=10&role=user with AES-128-ECB; the characters "
    "'&' and '=' are stripped from the supplied email.",
    "ECB encrypts identical plaintext blocks to identical ciphertext "
    "blocks, so blocks can be rearranged without the key.",
    "Craft an email that places 'admin' followed by eleven 0x0b bytes at "
    "a block boundary, isolating a validly padded admin block.",
    "Craft a second email whose length makes '&uid=10&role=' end exactly "
    "at a block boundary, then append the isolated admin block.",
    "The forged ciphertext decrypts to a profile with role=admin. The "
    "defence is an authenticated mode (for example AES-GCM); ECB must "
    "not be used for structured data.",
]


class EcbLab:
    """Local AES-128-ECB profile laboratory (cut-and-paste)."""

    def __init__(self, key: bytes | None = None):
        self._key = key if key is not None else secrets.token_bytes(16)
        if len(self._key) != 16:
            raise ValueError("Key must be exactly 16 bytes.")

    def profile_for(self, email: str) -> bytes:
        clean = str(email).replace("&", "").replace("=", "")
        profile = f"email={clean}&uid=10&role=user".encode("utf-8")
        return aes_ecb_encrypt(self._key, profile)

    def decrypt_profile(self, ciphertext: bytes) -> dict:
        raw = aes_ecb_decrypt(self._key, ciphertext)
        profile: dict[str, str] = {}
        for pair in raw.decode("utf-8", errors="replace").split("&"):
            if "=" in pair:
                name, value = pair.split("=", 1)
                profile[name] = value
        return profile

    def guidance(self) -> list[str]:
        return list(ECB_STEPS)


ecb_lab = EcbLab


def ecb_forge_admin(lab: EcbLab, email: str = "user@example.com") -> bytes:
    """Forge an ECB profile ciphertext that decrypts to role=admin."""
    clean = str(email).replace("&", "").replace("=", "") or "user@example.com"
    # Block 2 of this profile is exactly b"admin" + 11 bytes of 0x0b:
    # "email=" (6) + 10 filler bytes fill block 1.
    filler10 = (clean + "A" * 10)[:10]
    admin_source = lab.profile_for(filler10 + "admin" + "\x0b" * 11)
    admin_block = admin_source[16:32]
    # "email=" (6) + 13 filler bytes + "&uid=10&role=" (13) = 32 bytes,
    # so the role value starts exactly at a block boundary.
    filler13 = (clean + "A" * 13)[:13]
    prefix = lab.profile_for(filler13)[:32]
    return prefix + admin_block


def ecb_forge_admin_result(lab: EcbLab, email: str = "user@example.com") -> dict:
    forged = ecb_forge_admin(lab, email)
    return {"attack": "ecb_cut_and_paste",
            "forged_ciphertext_hex": forged.hex(),
            "decrypted_profile": lab.decrypt_profile(forged),
            "steps": lab.guidance()}


# ---------------------------------------------------------------------------
# Local laboratory: CBC bit flipping
# ---------------------------------------------------------------------------

CBC_BITFLIP_STEPS = [
    "The laboratory encrypts "
    "comment1=cooking%20MCs;userdata=<data>;comment2=... with AES-128-CBC "
    "and escapes ';' and '=' in the supplied data.",
    "The fixed prefix is exactly 32 bytes, so attacker-controlled data "
    "begins at a block boundary.",
    "In CBC, flipping a bit in a ciphertext block flips the same bit in "
    "the following plaintext block (while garbling the flipped block).",
    "XOR the preceding ciphertext block with known-plaintext XOR "
    "desired-plaintext to turn a block of 'A' characters into "
    "';admin=true;' followed by filler.",
    "The defence is authenticated encryption or encrypt-then-MAC; "
    "unauthenticated CBC provides no integrity.",
]


class CbcLab:
    """Local AES-128-CBC userdata laboratory (bit flipping)."""

    PREFIX = b"comment1=cooking%20MCs;userdata="
    SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"

    def __init__(self, key: bytes | None = None, iv: bytes | None = None):
        self._key = key if key is not None else secrets.token_bytes(16)
        self.iv = iv if iv is not None else secrets.token_bytes(16)
        if len(self._key) != 16 or len(self.iv) != 16:
            raise ValueError("Key and IV must each be exactly 16 bytes.")

    def encrypt_userdata(self, userdata: str | bytes) -> tuple[bytes, bytes]:
        if isinstance(userdata, bytes):
            userdata = userdata.decode("utf-8", errors="replace")
        escaped = userdata.replace(";", "%3B").replace("=", "%3D")
        plaintext = self.PREFIX + escaped.encode("utf-8") + self.SUFFIX
        return self.iv, aes_cbc_encrypt(self._key, self.iv, plaintext)

    # Short alias mirroring the profile-style laboratory APIs.
    userdata = encrypt_userdata

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        return aes_cbc_decrypt(self._key, iv, ciphertext)

    def is_admin(self, iv: bytes, ciphertext: bytes) -> bool:
        try:
            return b";admin=true;" in self.decrypt(iv, ciphertext)
        except ValueError:
            return False

    def guidance(self) -> list[str]:
        return list(CBC_BITFLIP_STEPS)


cbc_lab = CbcLab


def cbc_bitflip_admin(lab: CbcLab, userdata: str = "A" * 16) -> tuple[bytes, bytes]:
    """Return (iv, forged_ciphertext) decrypting to contain ;admin=true;."""
    known = (str(userdata).replace(";", "").replace("=", "") + "A" * 16)[:16]
    iv, ciphertext = lab.encrypt_userdata(known)
    desired = b";admin=true;AAAA"
    assert len(desired) == 16
    # Userdata block index is len(PREFIX)//16; flip the preceding block.
    target_block = len(CbcLab.PREFIX) // 16
    forged = bytearray(ciphertext)
    offset = (target_block - 1) * 16
    for i in range(16):
        forged[offset + i] ^= ord(known[i]) ^ desired[i]
    return iv, bytes(forged)


def cbc_bitflip_admin_result(lab: CbcLab, userdata: str = "A" * 16) -> dict:
    iv, forged = cbc_bitflip_admin(lab, userdata)
    plaintext = lab.decrypt(iv, forged)
    return {"attack": "cbc_bit_flipping", "iv_hex": iv.hex(),
            "forged_ciphertext_hex": forged.hex(),
            "is_admin": lab.is_admin(iv, forged),
            "decrypted_hex": plaintext.hex(),
            "decrypted_text": _printable_text(plaintext),
            "steps": lab.guidance()}


# ---------------------------------------------------------------------------
# MD5 / SHA-1 length extension (pure-Python compression with custom state)
# ---------------------------------------------------------------------------

_MD5_SHIFTS = ([7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 +
               [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4)
_MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]


def _left_rotate(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _md5_compress(state: tuple[int, int, int, int], block: bytes) -> tuple[int, int, int, int]:
    words = struct.unpack("<16I", block)
    a, b, c, d = state
    for i in range(64):
        if i < 16:
            f, g = (b & c) | (~b & d), i
        elif i < 32:
            f, g = (d & b) | (~d & c), (5 * i + 1) % 16
        elif i < 48:
            f, g = b ^ c ^ d, (3 * i + 5) % 16
        else:
            f, g = c ^ (b | ~d), (7 * i) % 16
        f = (f + a + _MD5_K[i] + words[g]) & 0xFFFFFFFF
        a, d, c = d, c, b
        b = (b + _left_rotate(f, _MD5_SHIFTS[i])) & 0xFFFFFFFF
    return tuple((old + new) & 0xFFFFFFFF
                 for old, new in zip(state, (a, b, c, d)))  # type: ignore[return-value]


def _sha1_compress(state: tuple[int, int, int, int, int], block: bytes) -> tuple[int, int, int, int, int]:
    words = list(struct.unpack(">16I", block))
    for i in range(16, 80):
        words.append(_left_rotate(
            words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1))
    a, b, c, d, e = state
    for i in range(80):
        if i < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif i < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif i < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        temp = (_left_rotate(a, 5) + f + e + k + words[i]) & 0xFFFFFFFF
        e, d, c, b, a = d, c, _left_rotate(b, 30), a, temp
    return tuple((old + new) & 0xFFFFFFFF
                 for old, new in zip(state, (a, b, c, d, e)))  # type: ignore[return-value]


def merkle_damgard_padding(algo: str, total_length: int) -> bytes:
    """Glue padding MD5/SHA-1 append to a message of ``total_length`` bytes."""
    algo = algo.lower().replace("-", "")
    if algo not in ("md5", "sha1"):
        raise ValueError("Algorithm must be 'md5' or 'sha1'.")
    if total_length < 0:
        raise ValueError("Message length must not be negative.")
    padding = b"\x80"
    while (total_length + len(padding)) % 64 != 56:
        padding += b"\x00"
    bit_length = (total_length * 8) & 0xFFFFFFFFFFFFFFFF
    padding += struct.pack("<Q" if algo == "md5" else ">Q", bit_length)
    return padding


def _continue_hash(algo: str, state_hex: str, processed_length: int,
                   append: bytes) -> str:
    """Continue MD5/SHA-1 from a digest state after ``processed_length`` bytes.

    ``processed_length`` must be a multiple of 64 (the original message
    plus its glue padding), which is exactly the length-extension setup.
    """
    if processed_length % 64 != 0:
        raise ValueError("Processed length must be a multiple of 64 bytes.")
    raw_state = bytes.fromhex(state_hex)
    total_length = processed_length + len(append)
    data = append + merkle_damgard_padding(algo, total_length)
    if algo == "md5":
        if len(raw_state) != 16:
            raise ValueError("MD5 digest must be 16 bytes (32 hex characters).")
        state = struct.unpack("<4I", raw_state)
        for i in range(0, len(data), 64):
            state = _md5_compress(state, data[i:i + 64])
        return struct.pack("<4I", *state).hex()
    if len(raw_state) != 20:
        raise ValueError("SHA-1 digest must be 20 bytes (40 hex characters).")
    state = struct.unpack(">5I", raw_state)
    for i in range(0, len(data), 64):
        state = _sha1_compress(state, data[i:i + 64])
    return struct.pack(">5I", *state).hex()


def length_extension(algo: str, original_hash_hex: str, original_len: int,
                     append: bytes | str,
                     secret_len: int | None = None,
                     secret_len_range=None) -> dict:
    """MD5/SHA-1 length-extension candidates.

    ``original_hash_hex`` is ``H(secret || data)`` and ``original_len`` is
    the length of the known ``data`` excluding the secret. For each
    candidate secret length, the glue padding that the hash function
    appended to ``secret || data`` is reconstructed, and the hash is
    continued over ``append``. The forged message is
    ``data || glue_padding || append``; ``forged_data_hex`` in each
    candidate is the suffix ``glue_padding || append`` to append to the
    known data. Supply ``secret_len`` for one candidate or
    ``secret_len_range`` (a range, or a ``(low, high)`` inclusive pair, or
    an iterable of lengths); the default range is 1..32.
    """
    algo_normalized = algo.lower().replace("-", "")
    if algo_normalized not in ("md5", "sha1"):
        raise ValueError("Algorithm must be 'md5' or 'sha1'.")
    if isinstance(append, str):
        append = append.encode("utf-8")
    if secret_len is not None and not isinstance(secret_len, int):
        # Accept a range/pair passed positionally in the secret_len slot.
        secret_len_range, secret_len = secret_len, None
    if secret_len is not None:
        lengths = [int(secret_len)]
    elif secret_len_range is None:
        lengths = list(range(1, 33))
    elif isinstance(secret_len_range, tuple) and len(secret_len_range) == 2:
        lengths = list(range(int(secret_len_range[0]), int(secret_len_range[1]) + 1))
    else:
        lengths = [int(value) for value in secret_len_range]
    candidates = []
    for candidate_len in lengths:
        if candidate_len < 0:
            raise ValueError("Secret length must not be negative.")
        total_original = candidate_len + original_len
        glue = merkle_damgard_padding(algo_normalized, total_original)
        processed = total_original + len(glue)
        new_hash = _continue_hash(algo_normalized, original_hash_hex,
                                  processed, append)
        forged_suffix = glue + append
        candidates.append({
            "secret_len": candidate_len,
            "new_hash": new_hash,
            "glue_padding_hex": glue.hex(),
            "append_hex": append.hex(),
            "forged_data_hex": forged_suffix.hex(),
            "forged_suffix_hex": forged_suffix.hex(),
        })
    return {"attack": "length_extension", "algo": algo_normalized,
            "original_hash": original_hash_hex.lower(),
            "original_len": original_len,
            "candidates": candidates,
            "detail": "Submit data || forged_data with new_hash; exactly one "
                      "candidate matches the true secret length. The defence "
                      "is HMAC or a hash without length extension (SHA-256 "
                      "with HMAC, SHA-3, or BLAKE2 keyed mode)."}


def verify_length_extension(algo: str, secret: bytes, original_data: bytes,
                            append: bytes | str, candidate: dict) -> bool:
    """Verify a candidate against the true secret using hashlib."""
    if isinstance(append, str):
        append = append.encode("utf-8")
    algo_normalized = algo.lower().replace("-", "")
    forged = bytes.fromhex(candidate["forged_data_hex"])
    expected = hashlib.new(algo_normalized,
                           secret + original_data + forged).hexdigest()
    return expected == candidate["new_hash"].lower()
