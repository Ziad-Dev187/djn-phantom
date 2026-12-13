"""Safe execution gate: allowlisted tools only, explicit confirmation, no shell.

This is the single path through which Djn Phantom runs external tools.
Commands are argv lists executed directly (never through a shell), with a
timeout, an output cap, and flags that write files blocked.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess

ALLOWLIST = {
    "nmap", "ping", "dig", "host", "whois", "curl", "ffuf", "gobuster",
    "strings", "file", "exiftool", "binwalk", "tshark", "john", "hashcat",
    "smbclient", "enum4linux-ng", "ldapsearch", "searchsploit", "whatweb",
    "nikto", "sqlmap", "nuclei", "checksec", "objdump", "readelf",
    "adb", "frida", "frida-ps", "objection", "apktool", "zipalign",
    "apksigner", "jadx", "aapt2",
    # v1.1.0: steganography, forensics, firmware and OCR tools.
    "steghide", "zsteg", "pngcheck", "vol", "volatility3", "yara",
    "capa", "floss", "tesseract", "unsquashfs",
}
# Flags that write files or sessions are blocked in the safe gate.
_BLOCKED_PREFIXES = ("-o", "--output", "--outfile", "--pot", "--session",
                     "-O", "--dump", "--os-shell", "--os-cmd", "--file-write",
                     "--file-read", "--write")
MAX_TIMEOUT = 600
MAX_OUTPUT = 200_000


def parse_command(text: str) -> list[str]:
    argv = shlex.split(text or "")
    if not argv:
        raise ValueError("Command is empty.")
    return argv


def validate_argv(argv: list[str]) -> list[str]:
    if not argv:
        raise ValueError("Command is empty.")
    tool = os.path.basename(argv[0])
    if tool not in ALLOWLIST:
        raise ValueError(
            f"Tool '{tool}' is not on the allowlist. Allowed: {', '.join(sorted(ALLOWLIST))}")
    for arg in argv[1:]:
        if any(arg == p or arg.startswith(p + "=") or
               (p.startswith("-o") and arg.startswith(p) and len(arg) > len(p))
               for p in _BLOCKED_PREFIXES):
            raise ValueError(f"Argument '{arg}' is blocked in the safe execution gate "
                             "(file-writing and session flags are not permitted).")
        if "\x00" in arg:
            raise ValueError("Argument contains a NUL byte.")
    return [tool, *argv[1:]]


def run_allowlisted(argv: list[str], confirm: bool = False, timeout: int = 120,
                    store=None, challenge_id: int | None = None) -> dict:
    """Run an allowlisted tool. Requires explicit confirmation."""
    if not confirm:
        raise ValueError("Execution requires explicit confirmation.")
    argv = validate_argv(argv)
    tool = argv[0]
    path = shutil.which(tool)
    if not path:
        raise ValueError(f"Tool '{tool}' is not installed on this system.")
    timeout = max(1, min(int(timeout or 120), MAX_TIMEOUT))
    try:
        proc = subprocess.run([path, *argv[1:]], capture_output=True,
                              timeout=timeout, shell=False)
        output = (proc.stdout or b"") + (proc.stderr or b"")
        returncode = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"") + (exc.stderr or b"")
        returncode = None
        timed_out = True
    truncated = len(output) > MAX_OUTPUT
    text = output[:MAX_OUTPUT].decode("utf-8", "replace")
    flags: list[str] = []
    if store is not None and challenge_id is not None:
        flags = store.find_flags_in_text(challenge_id, text)
        store.log_event(challenge_id, "command_run",
                        f"{' '.join(argv)[:200]} -> exit {returncode}"
                        + (" (timeout)" if timed_out else "")
                        + (f"; flags found: {len(flags)}" if flags else ""))
    return {"argv": argv, "returncode": returncode, "timed_out": timed_out,
            "output": text, "truncated": truncated, "flags_found": flags}


# ---------- sandboxed execution of unknown files ----------

def detect_sandbox() -> dict:
    return {"bubblewrap": shutil.which("bwrap"),
            "firejail": shutil.which("firejail")}


def build_sandbox_command(path: str, args: list[str] | None = None,
                          confirm: bool = False, confirm_root: bool = False,
                          euid: int | None = None) -> dict:
    """Build (but do not run) a no-network sandbox command for an unknown file."""
    if not confirm:
        raise ValueError("Sandboxed execution requires explicit confirmation.")
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else 1000
    if euid == 0 and not confirm_root:
        raise ValueError("Refusing to run as root without double confirmation. "
                         "Use a non-root account for unknown files.")
    if not path or "\x00" in path:
        raise ValueError("A file path is required.")
    tools = detect_sandbox()
    warnings = ["Network is disabled inside the sandbox.",
                "The file system is read-only except for a private temporary directory.",
                "Review the command before running it; a sandbox reduces risk, "
                "it does not eliminate it."]
    if tools["bubblewrap"]:
        argv = [tools["bubblewrap"], "--ro-bind", "/", "/",
                "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev",
                "--unshare-all", "--die-with-parent", "--", path, *(args or [])]
        engine = "bubblewrap"
    elif tools["firejail"]:
        argv = [tools["firejail"], "--net=none", "--private-tmp",
                "--read-only=/", "--", path, *(args or [])]
        engine = "firejail"
    else:
        raise ValueError("No sandbox engine found. Install bubblewrap or firejail: "
                         "sudo apt install -y bubblewrap")
    return {"engine": engine, "argv": argv, "warnings": warnings,
            "command": " ".join(shlex.quote(a) for a in argv)}


def run_sandboxed(path: str, args: list[str] | None = None, confirm: bool = False,
                  confirm_root: bool = False, timeout: int = 60) -> dict:
    built = build_sandbox_command(path, args, confirm=confirm,
                                  confirm_root=confirm_root)
    timeout = max(1, min(int(timeout or 60), MAX_TIMEOUT))
    try:
        proc = subprocess.run(built["argv"], capture_output=True,
                              timeout=timeout, shell=False)
        output = (proc.stdout or b"") + (proc.stderr or b"")
        returncode, timed_out = proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"") + (exc.stderr or b"")
        returncode, timed_out = None, True
    return {**built, "returncode": returncode, "timed_out": timed_out,
            "output": output[:MAX_OUTPUT].decode("utf-8", "replace")}
