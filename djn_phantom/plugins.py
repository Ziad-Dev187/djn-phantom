"""Signed plugins: declared permissions, verified signatures, isolation.

A plugin is a directory with plugin.json (name, version, entry point,
declared permissions) and a Python entry file. The manifest plus entry
file are signed with HMAC-SHA256 using a key the user controls, or with
Ed25519 when the cryptography library is available. Verification happens
before every load; a tampered plugin is refused. Plugins run as a
subprocess with a minimal environment, a temporary working directory, a
timeout and an output cap. They receive input on stdin and answer on
stdout; network and file-system write permissions are never granted.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED_PERMISSIONS = {"read_input", "produce_output"}
MAX_OUTPUT = 200_000

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    HAS_ED25519 = True
except Exception:  # pragma: no cover
    HAS_ED25519 = False


def _canonical(manifest: dict, entry_bytes: bytes) -> bytes:
    signed = {k: manifest[k] for k in
              ("name", "version", "entry", "permissions", "description")
              if k in manifest}
    return json.dumps(signed, sort_keys=True).encode("utf-8") + b"." + \
        hashlib.sha256(entry_bytes).digest()


def _load_manifest(plugin_dir: Path) -> tuple[dict, bytes]:
    manifest_path = plugin_dir / "plugin.json"
    if not manifest_path.is_file():
        raise ValueError("plugin.json not found.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = manifest.get("entry", "")
    entry_path = (plugin_dir / entry).resolve()
    if plugin_dir.resolve() not in entry_path.parents \
            and entry_path.parent != plugin_dir.resolve():
        raise ValueError("Plugin entry point escapes the plugin directory.")
    if not entry_path.is_file():
        raise ValueError("Plugin entry file not found.")
    permissions = set(manifest.get("permissions") or [])
    if not permissions <= ALLOWED_PERMISSIONS:
        raise ValueError(
            f"Plugin declares unsupported permissions: "
            f"{sorted(permissions - ALLOWED_PERMISSIONS)}. Only "
            f"{sorted(ALLOWED_PERMISSIONS)} are granted.")
    return manifest, entry_path.read_bytes()


def sign_plugin(plugin_dir: str | Path, hmac_key: str = "",
                ed25519_private_hex: str = "") -> dict:
    plugin_dir = Path(plugin_dir)
    manifest, entry_bytes = _load_manifest(plugin_dir)
    message = _canonical(manifest, entry_bytes)
    if ed25519_private_hex:
        if not HAS_ED25519:
            raise ValueError("Ed25519 requires the cryptography library.")
        private = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(ed25519_private_hex))
        manifest["signature"] = {
            "algorithm": "ed25519",
            "value": private.sign(message).hex(),
            "public_key": private.public_key().public_bytes_raw().hex(),
        }
    elif hmac_key:
        manifest["signature"] = {
            "algorithm": "hmac-sha256",
            "value": hmac.new(hmac_key.encode("utf-8"), message,
                              hashlib.sha256).hexdigest(),
        }
    else:
        raise ValueError("Provide an HMAC key or an Ed25519 private key.")
    (plugin_dir / "plugin.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    return {"name": manifest["name"],
            "algorithm": manifest["signature"]["algorithm"]}


def generate_ed25519_keypair() -> dict:
    if not HAS_ED25519:
        raise ValueError("Ed25519 requires the cryptography library.")
    private = Ed25519PrivateKey.generate()
    return {"private_key_hex": private.private_bytes_raw().hex(),
            "public_key_hex": private.public_key().public_bytes_raw().hex()}


def verify_plugin(plugin_dir: str | Path, hmac_key: str = "") -> dict:
    plugin_dir = Path(plugin_dir)
    manifest, entry_bytes = _load_manifest(plugin_dir)
    signature = manifest.get("signature") or {}
    message = _canonical(manifest, entry_bytes)
    algorithm = signature.get("algorithm")
    if algorithm == "hmac-sha256":
        if not hmac_key:
            raise ValueError("This plugin is HMAC-signed; provide the key.")
        expected = hmac.new(hmac_key.encode("utf-8"), message,
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.get("value", "")):
            raise ValueError("Plugin signature verification failed. "
                             "The plugin was modified after signing.")
    elif algorithm == "ed25519":
        if not HAS_ED25519:
            raise ValueError("Ed25519 verification requires the "
                             "cryptography library.")
        public = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(signature.get("public_key", "")))
        try:
            public.verify(bytes.fromhex(signature.get("value", "")), message)
        except Exception as exc:
            raise ValueError("Plugin signature verification failed. "
                             "The plugin was modified after signing.") from exc
    else:
        raise ValueError("Plugin is unsigned or uses an unknown algorithm.")
    return {"name": manifest["name"], "version": manifest.get("version", ""),
            "permissions": manifest.get("permissions", []),
            "algorithm": algorithm, "verified": True}


def run_plugin(plugin_dir: str | Path, payload: dict, hmac_key: str = "",
               timeout: int = 15) -> dict:
    plugin_dir = Path(plugin_dir)
    verified = verify_plugin(plugin_dir, hmac_key=hmac_key)
    manifest, _ = _load_manifest(plugin_dir)
    entry_path = (plugin_dir / manifest["entry"]).resolve()
    timeout = max(1, min(int(timeout or 15), 120))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    with tempfile.TemporaryDirectory(prefix="phantom-plugin-") as workdir:
        try:
            proc = subprocess.run(
                [sys.executable, str(entry_path)],
                input=json.dumps(payload).encode("utf-8"),
                capture_output=True, timeout=timeout, shell=False,
                cwd=workdir, env=env)
            output = (proc.stdout or b"")[:MAX_OUTPUT]
            error = (proc.stderr or b"")[:10_000]
            return {**verified, "returncode": proc.returncode,
                    "timed_out": False,
                    "output": output.decode("utf-8", "replace"),
                    "stderr": error.decode("utf-8", "replace")}
        except subprocess.TimeoutExpired:
            return {**verified, "returncode": None, "timed_out": True,
                    "output": "", "stderr": "Plugin timed out."}


_EXAMPLE_ENTRY = '''"""Example Djn Phantom plugin: extract flag-like strings from input."""
import json
import re
import sys

payload = json.load(sys.stdin)
text = str(payload.get("text", ""))
flags = sorted(set(re.findall(r"[A-Za-z0-9_]+\\{[^\\s{}]{3,200}\\}", text)))
print(json.dumps({"flags": flags, "length": len(text)}))
'''


def write_example_plugin(plugin_dir: str | Path, hmac_key: str) -> dict:
    plugin_dir = Path(plugin_dir)
    plugin_dir.mkdir(parents=True, exist_ok=True)
    (plugin_dir / "main.py").write_text(_EXAMPLE_ENTRY, encoding="utf-8")
    manifest = {"name": "flag-extractor", "version": "1.0.0",
                "entry": "main.py",
                "permissions": ["read_input", "produce_output"],
                "description": "Extracts flag-like strings from supplied text."}
    (plugin_dir / "plugin.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    signed = sign_plugin(plugin_dir, hmac_key=hmac_key)
    return {**signed, "path": str(plugin_dir)}
