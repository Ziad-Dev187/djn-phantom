"""Djn Phantom vault: encryption of sensitive data at rest.

- If the cryptography library is available: AES-256-GCM.
- Without it: a documented stdlib construction - PBKDF2/HMAC key derivation, HMAC-CTR stream,
  Encrypt-then-MAC with HMAC-SHA256 and constant-time verification. Never plain text.
- Key: user passphrase (DJN_PHANTOM_PASSPHRASE) via PBKDF2,
  or a random local device key with 600 permissions in a 700 directory.
No textual secrets in code, ever.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path

try:  # optional: python3-cryptography on Kali
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover
    AESGCM = None
    HAS_CRYPTOGRAPHY = False

PREFIX = "enc:v1:"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def device_key_path() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "djn-phantom" / "device.key"


class Vault:
    """Encrypt/decrypt short text values (flags, loot, secrets)."""

    def __init__(self, master_key: bytes, backend: str | None = None):
        if len(master_key) < 32:
            master_key = hashlib.sha256(master_key).digest()
        self._master = master_key[:32]
        self.backend = backend or ("aesgcm" if HAS_CRYPTOGRAPHY else "hmac-ctr-etm")
        if self.backend == "aesgcm" and not HAS_CRYPTOGRAPHY:
            self.backend = "hmac-ctr-etm"
        self._enc_key = hmac.new(self._master, b"djn-phantom/enc", hashlib.sha256).digest()
        self._mac_key = hmac.new(self._master, b"djn-phantom/mac", hashlib.sha256).digest()

    # ----- construction -----
    @classmethod
    def from_passphrase(cls, passphrase: str, salt: bytes,
                        iterations: int = 600_000) -> "Vault":
        if not passphrase:
            raise ValueError("Passphrase is empty")
        key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt,
                                  iterations, dklen=32)
        return cls(key)

    @classmethod
    def from_device_key(cls, path: Path | None = None) -> "Vault":
        path = Path(path) if path else device_key_path()
        ensure_private_dir(path.parent)
        if path.exists():
            raw = path.read_bytes().strip()
            try:
                key = base64.urlsafe_b64decode(raw)
            except Exception:
                key = hashlib.sha256(raw).digest()
            if len(key) < 32:
                key = hashlib.sha256(key).digest()
        else:
            key = secrets.token_bytes(32)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, base64.urlsafe_b64encode(key))
            finally:
                os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return cls(key)

    @classmethod
    def default(cls, salt: bytes, key_path: Path | None = None) -> "Vault":
        passphrase = os.environ.get("DJN_PHANTOM_PASSPHRASE", "")
        if passphrase:
            return cls.from_passphrase(passphrase, salt)
        return cls.from_device_key(key_path)

    # ----- encryption -----
    def encrypt(self, plaintext: str) -> str:
        if plaintext is None:
            plaintext = ""
        data = plaintext.encode("utf-8")
        nonce = secrets.token_bytes(16)
        if self.backend == "aesgcm":
            ct = AESGCM(self._master).encrypt(nonce[:12], data, b"djn-phantom")
            return f"{PREFIX}aesgcm:{_b64e(nonce[:12])}:{_b64e(ct)}"
        ct = self._xor_stream(nonce, data)
        tag = hmac.new(self._mac_key, nonce + ct, hashlib.sha256).digest()
        return f"{PREFIX}hmac:{_b64e(nonce)}:{_b64e(ct)}:{_b64e(tag)}"

    def decrypt(self, value: str) -> str:
        if not value or not value.startswith(PREFIX):
            return value or ""  # legacy unencrypted value: returned as-is for migration
        parts = value[len(PREFIX):].split(":")
        kind = parts[0]
        if kind == "aesgcm":
            if not HAS_CRYPTOGRAPHY:
                raise ValueError("Value is AES-GCM encrypted but the cryptography library is unavailable")
            nonce, ct = _b64d(parts[1]), _b64d(parts[2])
            return AESGCM(self._master).decrypt(nonce, ct, b"djn-phantom").decode("utf-8")
        if kind == "hmac":
            nonce, ct, tag = _b64d(parts[1]), _b64d(parts[2]), _b64d(parts[3])
            expected = hmac.new(self._mac_key, nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, tag):
                raise ValueError("Encrypted value failed integrity verification (wrong key or tampering)")
            return self._xor_stream(nonce, ct).decode("utf-8")
        raise ValueError(f"Unknown encryption format: {kind}")

    def _xor_stream(self, nonce: bytes, data: bytes) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < len(data):
            block = hmac.new(self._enc_key, nonce + counter.to_bytes(8, "big"),
                             hashlib.sha256).digest()
            out.extend(block)
            counter += 1
        return bytes(a ^ b for a, b in zip(data, out))

    @staticmethod
    def is_encrypted(value: str) -> bool:
        return bool(value) and value.startswith(PREFIX)

    def status(self) -> dict:
        return {
            "backend": self.backend,
            "cryptography_available": HAS_CRYPTOGRAPHY,
            "key_source": "passphrase" if os.environ.get("DJN_PHANTOM_PASSPHRASE")
                          else "device-key",
        }
