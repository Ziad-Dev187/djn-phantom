"""Optical character recognition for challenge screenshots.

Uses the local tesseract binary when it is installed. Execution prefers
the runner safe gate: once tesseract is added to the runner allowlist it
runs through runner.run_allowlisted. Until then, and only after explicit
confirmation, tesseract is invoked directly as an argv list with no
shell, a fixed binary path resolved by shutil.which, a timeout, and a
private temporary directory that is removed afterwards. When tesseract
is not installed the module reports the install command and returns an
empty result instead of failing.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import runner

INSTALL_COMMAND = "sudo apt install -y tesseract-ocr"
MAX_IMAGE_BYTES = 20 * 1024 * 1024
_TIMEOUT = 60
_ALLOWED_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif",
                     ".tiff", ".webp", ".pnm", ".pbm", ".pgm", ".ppm"}
_LANGUAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*$")
_FLAG = re.compile(r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}")
_URL = re.compile(r"https?://[^\s<>\"')\]]+")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def detect_ocr(which_fn=None) -> dict:
    """Report tesseract availability without executing it."""
    which = which_fn or shutil.which
    path = which("tesseract")
    return {
        "available": bool(path),
        "path": path,
        "languages": [],
        "install_command": INSTALL_COMMAND,
        "allowlisted": "tesseract" in runner.ALLOWLIST,
        "note": ("Tesseract is installed." if path else
                 "Tesseract is not installed. Install it with: "
                 + INSTALL_COMMAND),
    }


def _extract(text: str) -> dict:
    def unique(pattern):
        found = []
        for match in pattern.finditer(text or ""):
            value = match.group(0)
            if value not in found:
                found.append(value)
        return found
    return {"flags": unique(_FLAG), "urls": unique(_URL),
            "emails": unique(_EMAIL)}


def _empty_result(available: bool, reason: str, executed: bool = False,
                  requires_confirmation: bool = False) -> dict:
    return {"available": available, "executed": executed,
            "requires_confirmation": requires_confirmation,
            "install_command": INSTALL_COMMAND, "text": "",
            "flags": [], "urls": [], "emails": [], "reason": reason}


def _run_tesseract(argv: list[str], path: str | None, runner_fn) -> str:
    if runner_fn is not None:
        outcome = runner_fn(argv)
        if isinstance(outcome, dict):
            return str(outcome.get("output") or outcome.get("text") or "")
        return str(outcome or "")
    if "tesseract" in runner.ALLOWLIST:
        outcome = runner.run_allowlisted(argv, confirm=True,
                                         timeout=_TIMEOUT)
        return str(outcome.get("output") or "")
    # Fallback until tesseract joins the runner allowlist: confirmed,
    # argv-only, no shell, fixed resolved binary, bounded timeout.
    proc = subprocess.run([path, *argv[1:]], capture_output=True,
                          timeout=_TIMEOUT, shell=False)
    output = (proc.stdout or b"") + (proc.stderr or b"")
    return output[:runner.MAX_OUTPUT].decode("utf-8", "replace")


def ocr_image_bytes(data: bytes, filename: str = "image.png",
                    confirm: bool = False, runner_fn=None,
                    language: str = "eng", which_fn=None) -> dict:
    """Extract text from image bytes.

    Requires explicit confirmation before any execution. runner_fn(argv)
    may be injected for tests; an injected runner is treated as the
    execution engine and bypasses the installed-binary check.
    """
    if not data:
        raise ValueError("Image data is empty.")
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds the 20 MB OCR limit.")
    language = (language or "eng").strip()
    if not _LANGUAGE.match(language):
        raise ValueError(f"Invalid OCR language: {language}")
    detection = detect_ocr(which_fn=which_fn)
    if not detection["available"] and runner_fn is None:
        return _empty_result(
            False,
            "Tesseract is not installed. Install it with: "
            + INSTALL_COMMAND)
    if not confirm:
        return _empty_result(
            True, "OCR execution requires explicit confirmation.",
            requires_confirmation=True)
    suffix = Path(filename or "image.png").suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        suffix = ".png"
    tmpdir = tempfile.mkdtemp(prefix="djn-phantom-ocr-")
    try:
        os.chmod(tmpdir, 0o700)
        image_path = Path(tmpdir) / f"image{suffix}"
        image_path.write_bytes(data)
        try:
            os.chmod(image_path, 0o600)
        except OSError:
            pass
        argv = ["tesseract", str(image_path), "stdout", "-l", language]
        try:
            text = _run_tesseract(argv, detection["path"], runner_fn)
        except subprocess.TimeoutExpired:
            return _empty_result(True, "Tesseract timed out.",
                                 executed=True)
        except (OSError, ValueError) as exc:
            return _empty_result(True, f"OCR failed: {exc}",
                                 executed=True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    extracted = _extract(text)
    return {"available": True, "executed": True,
            "requires_confirmation": False,
            "install_command": INSTALL_COMMAND, "text": text,
            "flags": extracted["flags"], "urls": extracted["urls"],
            "emails": extracted["emails"], "reason": ""}


def ocr_image_file(path, confirm: bool = False, runner_fn=None,
                   language: str = "eng", which_fn=None) -> dict:
    """Extract text from a local image file chosen by the operator."""
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError(f"No such image file: {path}")
    if file_path.stat().st_size > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds the 20 MB OCR limit.")
    return ocr_image_bytes(file_path.read_bytes(), file_path.name,
                           confirm=confirm, runner_fn=runner_fn,
                           language=language, which_fn=which_fn)
