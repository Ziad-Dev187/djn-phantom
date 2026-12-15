"""Execution gate: allowlisted tools only, explicit confirmation, no shell.

This is the single path through which Djn Phantom runs external tools.
Commands are argv lists executed directly (never through a shell), with a
timeout and an output cap.

The gate is a guard against mistakes, not a sandbox. Each allowlisted
tool has a per-tool flag policy below: only the listed flags are
accepted and anything unknown is rejected by default, which keeps out
the common file-writing, config-loading and code-loading flags. An
accepted command still runs with the operator's own privileges and can
read local files and use the network, so review every command before
confirming it. For unknown files, use the sandbox helper instead.
"""
from __future__ import annotations

import os
import re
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
    # Steganography, forensics, firmware and OCR tools.
    "steghide", "zsteg", "pngcheck", "vol", "volatility3", "yara",
    "capa", "floss", "tesseract", "unsquashfs",
}
MAX_TIMEOUT = 600
MAX_OUTPUT = 200_000


def _spec(short_bool="", short_value="", long_bool=(), long_value=(),
          dash_bool=(), dash_value=()):
    """Flag policy for one tool.

    ``short`` flags are single characters and may be clustered
    (``-sV``); ``long`` flags use ``--name``; ``dash`` flags are the
    single-dash multi-letter form some tools use (``-mc 200``).
    A flag listed as a value flag consumes the next argument (or the
    rest of its own argument). Anything not listed is rejected.
    """
    return {
        "short_bool": set(short_bool),
        "short_value": set(short_value),
        "long_bool": set(long_bool),
        "long_value": set(long_value),
        "dash_bool": set(dash_bool),
        "dash_value": set(dash_value),
    }


_HELP = ("help", "version")
# Per-tool flag policy. Deliberately absent everywhere: flags that write
# output files, load a config or script, or hand the tool arbitrary
# code (for example curl -o/-K/-T, tshark -w, jadx -d, binwalk -e,
# hashcat --potfile-path, sqlmap --eval, smbclient -c, frida -l).
# Tools whose normal run writes files (jadx, apktool, objection) are
# limited to help/version here; their working commands stay copy-ready
# templates for a deliberate terminal run.
TOOL_POLICIES = {
    "nmap": _spec(
        short_bool="AFORvfn6h", short_value="spTPDSegi",
        long_bool=_HELP + ("open", "reason", "traceroute", "packet-trace",
                           "system-dns", "resolve-all", "unique", "iflist",
                           "privileged", "unprivileged", "send-eth",
                           "send-ip", "badsum", "adler32", "version-trace"),
        long_value=("script", "top-ports", "min-rate", "max-rate",
                    "min-parallelism", "max-parallelism", "host-timeout",
                    "scan-delay", "max-scan-delay", "max-retries",
                    "initial-rtt-timeout", "max-rtt-timeout",
                    "min-rtt-timeout", "source-port", "data-length",
                    "ttl", "mtu", "exclude", "dns-servers", "spoof-mac",
                    "proxies", "version-intensity")),
    "ping": _spec(short_bool="nqv46h", short_value="ciWstI",
                  long_bool=_HELP),
    "dig": _spec(short_bool="46hv", short_value="tpbqxc"),
    "host": _spec(short_bool="avh", short_value="tWR"),
    "whois": _spec(short_bool="Ih", short_value="hp"),
    "curl": _spec(
        short_bool="sSiIkLfvGh", short_value="mHXduAebwxFo",
        long_bool=_HELP + ("silent", "show-error", "include", "head",
                           "insecure", "location", "fail", "verbose",
                           "get", "compressed", "http1.1", "http2",
                           "ipv4", "ipv6", "no-buffer", "path-as-is"),
        long_value=("output", "max-time", "connect-timeout", "retry", "header",
                    "request", "data", "data-raw", "data-binary",
                    "data-urlencode", "json", "form", "user",
                    "user-agent", "referer", "cookie", "write-out",
                    "url", "proxy", "noproxy", "resolve", "connect-to",
                    "interface", "limit-rate", "range")),
    "ffuf": _spec(
        short_bool="svcrh", short_value="uwHXdtpbe",
        dash_bool=("ac", "ic", "recursion", "ignore-body", "color",
                   "verbose", "silent"),
        dash_value=("mc", "fc", "ms", "fs", "mr", "fr", "fl", "ml",
                    "mw", "fw", "mt", "ft", "mode", "rate", "timeout",
                    "recursion-depth", "delay", "maxtime", "maxtime-job")),
    "gobuster": _spec(
        short_bool="krqvfnezh", short_value="uwtxsbHacmdp",
        long_bool=_HELP + ("quiet", "verbose", "insecure",
                           "follow-redirect", "show-ips", "expanded",
                           "no-status", "no-progress", "add-slash",
                           "retry", "wildcard"),
        long_value=("url", "wordlist", "threads", "extensions",
                    "status-codes", "status-codes-blacklist", "domain",
                    "resolver", "timeout", "useragent", "cookie",
                    "method", "proxy", "delay", "pattern", "exclude-length")),
    "strings": _spec(
        short_bool="oawfh", short_value="ntes",
        long_bool=_HELP + ("all", "print-file-name",
                           "include-all-whitespace"),
        long_value=("bytes", "radix", "encoding", "separator")),
    "file": _spec(
        short_bool="biLkzhv", short_value="e",
        long_bool=_HELP + ("brief", "mime", "mime-type", "mime-encoding",
                           "dereference", "keep-going", "uncompress",
                           "no-pad", "preserve-date", "apple",
                           "extension"),
        long_value=("exclude", "separator")),
    # exiftool is validated by _validate_exiftool (tag arguments).
    "exiftool": _spec(),
    "binwalk": _spec(
        short_bool="BRAWHIqvh", short_value="yxol",
        long_bool=_HELP + ("signature", "raw", "opcodes", "entropy",
                           "hexdump", "strings", "quiet", "verbose",
                           "nplot"),
        long_value=("include", "exclude", "offset", "length", "block")),
    "tshark": _spec(
        short_bool="qxVnPlh", short_value="rYTeciztfdaEsB",
        long_bool=_HELP + ("quiet", "verbose"),
        long_value=("read-file", "display-filter", "capture-filter",
                    "interface", "count", "field-separator")),
    "john": _spec(
        long_bool=_HELP + ("show", "test", "stdout"),
        long_value=("wordlist", "format", "rules", "list", "encoding",
                    "min-length", "max-length", "incremental",
                    "external", "mask", "regex", "fork", "node",
                    "max-run-time", "verbosity")),
    "hashcat": _spec(
        short_bool="OqhVh", short_value="maw",
        long_bool=_HELP + ("quiet", "potfile-disable", "show", "left",
                           "username", "status", "increment",
                           "optimized-kernel-enable",
                           "backend-ignore-cuda", "backend-ignore-opencl",
                           "backend-ignore-hip", "backend-ignore-metal"),
        long_value=("hash-type", "attack-mode", "workload-profile",
                    "runtime", "status-timer", "increment-min",
                    "increment-max", "custom-charset1", "custom-charset2",
                    "custom-charset3", "custom-charset4", "separator",
                    "username-prefix", "backend-devices", "opencl-device-types")),
    "smbclient": _spec(
        short_bool="Nkh", short_value="LUpWmtd",
        long_bool=_HELP + ("no-pass", "kerberos", "list"),
        long_value=("user", "port", "workgroup", "max-protocol",
                    "min-protocol", "timeout", "debuglevel")),
    "enum4linux-ng": _spec(
        short_bool="ASGUPvh", short_value="upwdtR",
        long_bool=_HELP + ("all", "shares", "groups", "users",
                           "pass-pol", "verbose"),
        long_value=("user", "pass", "workgroup", "domain", "timeout",
                    "rid-ranges")),
    "ldapsearch": _spec(
        short_bool="xh", short_value="HbDwszlYoO",
        long_bool=_HELP),
    "searchsploit": _spec(
        short_bool="tjwvceph",
        long_bool=_HELP + ("title", "json", "www", "verbose", "case",
                           "exact", "path", "colour", "color")),
    "whatweb": _spec(
        short_bool="vqh", short_value="aUH",
        long_bool=_HELP + ("verbose", "quiet", "no-errors"),
        long_value=("aggression", "user-agent", "header", "max-threads",
                    "open-timeout", "read-timeout", "follow-redirect",
                    "wait", "proxy")),
    "nikto": _spec(
        dash_bool=("ssl", "nossl", "followredirects", "Version", "Help"),
        dash_value=("h", "p", "Tuning", "timeout", "maxtime", "Display",
                    "vhost", "useproxy", "id", "evasion", "root",
                    "cgidirs", "cookies", "useragent", "pause",
                    "max-requests")),
    "sqlmap": _spec(
        short_bool="h", short_value="upv",
        long_bool=_HELP + ("batch", "dbs", "tables", "columns", "banner",
                           "current-user", "current-db", "hostname",
                           "is-dba", "users", "passwords", "privileges",
                           "roles", "schema", "count", "random-agent",
                           "fresh-queries", "skip-static", "text-only",
                           "titles", "forms", "smart", "check-waf",
                           "identify-waf", "mobile", "hpp",
                           "exclude-sysdbs", "skip-urlencode", "chunked",
                           "identify-waf", "banner"),
        long_value=("url", "data", "cookie", "user-agent", "referer",
                    "host", "headers", "proxy", "auth-type", "auth-cred",
                    "level", "risk", "threads", "timeout", "retries",
                    "delay", "technique", "dbms", "os", "prefix",
                    "suffix", "param", "skip", "db", "tbl", "col",
                    "start", "stop", "first", "last", "crawl",
                    "crawl-exclude", "csrf-token", "csrf-url", "safe-url",
                    "safe-freq", "time-sec", "union-cols", "union-char",
                    "union-from", "dns-domain", "second-url",
                    "second-req", "param-del", "cookie-del")),
    "nuclei": _spec(
        short_bool="vh",
        dash_bool=("silent", "nc", "duc", "version", "stats", "as",
                   "fhr", "dr"),
        dash_value=("u", "l", "t", "tags", "severity", "type", "c", "rl",
                    "timeout", "retries", "H", "proxy", "etags", "eid",
                    "si", "bs", "mhe", "exclude-templates", "author",
                    "target", "list", "templates", "concurrency",
                    "rate-limit", "header", "exclude-tags",
                    "exclude-id", "stats-interval", "bulk-size",
                    "max-host-error")),
    "checksec": _spec(
        long_bool=_HELP + ("extended", "fortify", "proc-all",
                           "proc-libs", "kernel", "listfile"),
        long_value=("file", "dir", "format", "fortify-file", "proc")),
    "objdump": _spec(
        short_bool="dDtThxsvh", short_value="jM",
        long_bool=_HELP + ("disassemble", "disassemble-all", "syms",
                           "dynamic-syms", "headers", "all-headers",
                           "full-contents", "source", "reloc",
                           "dynamic-reloc", "debugging", "wide"),
        long_value=("section", "disassembler-options", "start-address",
                    "stop-address", "adjust-vma")),
    "readelf": _spec(
        short_bool="ahlSrdVWIn", short_value="xp",
        long_bool=_HELP + ("all", "file-header", "program-headers",
                           "section-headers", "syms", "dyn-syms",
                           "relocs", "dynamic", "version-info", "wide",
                           "notes", "histogram", "arch-specific"),
        long_value=("hex-dump", "string-dump")),
    "adb": _spec(
        short_bool="derplh", short_value="sHt",
        long_bool=_HELP,
        long_value=("pid",)),
    "frida": _spec(
        short_bool="Uqh", short_value="fnpNDH",
        long_bool=_HELP + ("usb", "no-pause", "quiet"),
        long_value=("file", "attach-name", "attach-pid", "device",
                    "host")),
    "frida-ps": _spec(
        short_bool="Uaih", short_value="DH",
        long_bool=_HELP + ("usb", "applications", "installed", "json"),
        long_value=("device", "host")),
    "objection": _spec(short_bool="h", long_bool=_HELP),
    "apktool": _spec(short_bool="h", long_bool=_HELP,
                     dash_bool=("version",)),
    "zipalign": _spec(short_bool="cvph", long_bool=_HELP),
    "apksigner": _spec(
        long_bool=_HELP + ("verbose", "print-certs", "print-certs-pem"),
        long_value=("min-sdk-version", "max-sdk-version")),
    "jadx": _spec(short_bool="h", long_bool=_HELP),
    "aapt2": _spec(long_bool=_HELP + ("values", "include-meta-data")),
    "steghide": _spec(short_bool="vqh", short_value="p",
                      long_bool=_HELP),
    "zsteg": _spec(
        short_bool="avqh", short_value="b",
        long_bool=_HELP + ("all", "verbose", "quiet"),
        long_value=("bits", "limit", "channels", "order")),
    "pngcheck": _spec(
        short_bool="vqcftps7h",
        long_bool=_HELP + ("verbose", "quiet", "color", "text",
                           "search", "force")),
    "vol": _spec(
        short_bool="qh", short_value="frs",
        long_bool=_HELP + ("quiet",),
        long_value=("file", "renderer", "parallelism",
                    "single-location", "symbol-dirs")),
    "volatility3": _spec(
        short_bool="qh", short_value="frs",
        long_bool=_HELP + ("quiet",),
        long_value=("file", "renderer", "parallelism",
                    "single-location", "symbol-dirs")),
    "yara": _spec(
        short_bool="rsmgwvhn", short_value="dtaplki",
        long_bool=_HELP + ("recursive", "strings", "metadata", "tags",
                           "negate", "no-warnings", "print-namespace",
                           "print-meta", "print-tags", "print-strings",
                           "print-string-length"),
        long_value=("define", "tag", "timeout", "threads",
                    "max-strings", "identifier", "max-rules")),
    "capa": _spec(
        short_bool="vqdjh", short_value="rstf",
        long_bool=_HELP + ("json", "color", "no-color", "verbose",
                           "quiet", "debug"),
        long_value=("rules", "signatures", "tag", "format")),
    "floss": _spec(
        short_bool="qvh", short_value="n",
        long_bool=_HELP + ("quiet", "verbose", "no-static-strings",
                           "no-stack-strings", "no-tight-strings",
                           "no-decoded-strings"),
        long_value=("min-length", "format", "language")),
    "tesseract": _spec(
        short_bool="h", short_value="l",
        long_bool=_HELP + ("list-langs",),
        long_value=("psm", "oem", "dpi", "tessdata-dir")),
    "unsquashfs": _spec(
        short_bool="slch", short_value="p",
        long_bool=_HELP + ("stat", "list", "ls", "ll", "lc"),
        long_value=("processors",)),
}
def parse_command(text: str) -> list[str]:
    argv = shlex.split(text or "")
    if not argv:
        raise ValueError("Command is empty.")
    return argv


def _reject(tool: str, arg: str) -> ValueError:
    return ValueError(
        f"Argument '{arg}' is not permitted for '{tool}' in the "
        "execution gate. Only the documented read and scan flags for "
        "each tool are accepted; run anything else deliberately in "
        "your own terminal.")


def _parse_flags(tool: str, args: list[str]):
    """Split args into (positionals, [(flag, value-or-None), ...]).

    Unknown flags raise ValueError: the policy is an allowlist, so a
    flag nobody listed is rejected rather than waved through.
    """
    policy = TOOL_POLICIES[tool]
    positionals: list[str] = []
    seen: list[tuple[str, str | None]] = []
    i = 0
    only_positional = False
    while i < len(args):
        arg = args[i]
        i += 1
        if only_positional or arg == "-" or not arg.startswith("-") \
                or arg == "":
            positionals.append(arg)
            continue
        if arg == "--":
            only_positional = True
            continue
        if arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            if name in policy["long_bool"]:
                if eq:
                    raise _reject(tool, arg)
                seen.append((name, None))
            elif name in policy["long_value"]:
                if not eq:
                    if i >= len(args):
                        raise ValueError(f"Flag '--{name}' needs a value.")
                    value = args[i]
                    i += 1
                seen.append((name, value))
            else:
                raise _reject(tool, arg)
            continue
        body = arg[1:]
        name, eq, value = body.partition("=")
        if name in policy["dash_bool"] or name in policy["dash_value"]:
            if name in policy["dash_bool"]:
                if eq:
                    raise _reject(tool, arg)
                seen.append((name, None))
            else:
                if not eq:
                    if i >= len(args):
                        raise ValueError(f"Flag '-{name}' needs a value.")
                    value = args[i]
                    i += 1
                seen.append((name, value))
            continue
        if eq:
            raise _reject(tool, arg)
        # Short cluster: booleans may cluster; a value flag takes the
        # rest of the cluster or the next argument and ends it.
        j = 0
        while j < len(body):
            flag = body[j]
            if flag in policy["short_bool"]:
                seen.append((flag, None))
                j += 1
            elif flag in policy["short_value"]:
                rest = body[j + 1:]
                if rest:
                    seen.append((flag, rest))
                else:
                    if i >= len(args):
                        raise ValueError(f"Flag '-{flag}' needs a value.")
                    seen.append((flag, args[i]))
                    i += 1
                j = len(body)
            else:
                raise _reject(tool, "-" + flag)
    return positionals, seen


def _validate_exiftool(args: list[str]) -> None:
    """exiftool reads metadata by default but writes on assignment.

    Accept read options and tag names (-DateTimeOriginal,
    -EXIF:Make); reject assignments (-Comment=x, Comment=x), output
    redirection (-o, -w, -<, ->) and config loading.
    """
    read_bool = {"json", "csv", "G", "s", "a", "u", "n", "b", "r",
                 "f", "m", "q", "t", "T", "h", "ver", "list", "listw",
                 "listf", "listg", "listd", "listx"}
    read_value = {"ext", "d", "charset", "lang", "sep"}
    tag = re.compile(r"^-[A-Za-z][A-Za-z0-9_]*(:[A-Za-z][A-Za-z0-9_]*)?$")
    for arg in args:
        if not arg.startswith("-") or arg == "-":
            if re.match(r"^[A-Za-z][A-Za-z0-9_]*(:[A-Za-z]+)?=", arg):
                raise _reject("exiftool", arg)
            continue
        name, eq, _value = arg[1:].partition("=")
        if name in read_bool and not eq:
            continue
        if name in read_value:
            continue
        if not eq and tag.match(arg) and name[:1].isupper():
            continue
        raise _reject("exiftool", arg)


def _validate_special(tool: str, positionals: list[str],
                      seen: list[tuple[str, str | None]]) -> None:
    """Per-tool rules that a flag list alone cannot express."""
    flags = {name for name, _ in seen}
    values = {}
    for name, value in seen:
        values.setdefault(name, []).append(value)

    if tool == "nmap":
        for value in values.get("script", []):
            # Script names and categories only, never a path to a
            # local .nse file.
            if not re.fullmatch(r"[A-Za-z0-9_,*+\-]+", value or ""):
                raise _reject(tool, "--script " + str(value))
    elif tool == "curl":
        for name in ("o", "output"):
            for value in values.get(name, []):
                # Discarding the body is the one safe output target.
                if value != "/dev/null":
                    raise _reject(tool, "-o " + str(value))
        for name in ("d", "data", "data-raw", "data-binary",
                     "data-urlencode", "json"):
            for value in values.get(name, []):
                if (value or "").startswith("@"):
                    raise _reject(tool, "data from a local file")
        for value in values.get("F", []) + values.get("form", []):
            if ":@" in (value or "") or (value or "").startswith("<"):
                raise _reject(tool, "form upload from a local file")
        for name in ("b", "cookie"):
            for value in values.get(name, []):
                if "=" not in (value or ""):
                    # Without '=' curl reads cookies from a file.
                    raise _reject(tool, "cookie file")
        for pos in positionals:
            match = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*)://", pos)
            if match and match.group(1).lower() not in (
                    "http", "https", "ftp", "ftps"):
                raise _reject(tool, pos)
            if re.match(r"^(file|dict|gopher|scp|sftp|telnet|ldap|"
                        r"ldaps|smb|smbs|tftp|mqtt|ws|wss):", pos):
                raise _reject(tool, pos)
    elif tool == "dig":
        for pos in positionals:
            if pos.startswith("+") and not re.fullmatch(
                    r"\+[a-z][a-z0-9\-]*(=[^\s]*)?", pos):
                raise _reject(tool, pos)
    elif tool == "gobuster":
        if not positionals or positionals[0] not in (
                "dir", "dns", "vhost", "fuzz"):
            raise ValueError(
                "gobuster needs a mode: dir, dns, vhost or fuzz.")
    elif tool == "adb":
        if not positionals:
            raise ValueError("adb needs a subcommand.")
        sub = positionals[0]
        if sub == "shell":
            raise _reject(tool, "adb shell")
        if sub not in ("devices", "install", "logcat",
                       "wait-for-device", "exec-out", "version",
                       "get-state", "get-serialno"):
            raise _reject(tool, "adb " + sub)
        if sub == "exec-out" and positionals[1:] != ["screencap"]:
            raise _reject(tool, "adb exec-out " +
                          " ".join(positionals[1:]))
    elif tool in ("frida", "frida-ps", "objection", "apktool", "jadx"):
        if positionals:
            # frida spawns/attaches by flag; jadx, apktool and
            # objection write files or open a shell when given a
            # target, so only their help/version output runs here.
            raise _reject(tool, positionals[0])
    elif tool == "zipalign":
        if "c" not in flags:
            raise ValueError(
                "zipalign only runs in check mode (-c) in the gate; "
                "aligning writes a new file.")
    elif tool == "apksigner":
        if not positionals or positionals[0] != "verify":
            raise ValueError("apksigner only runs 'verify' in the gate.")
    elif tool == "aapt2":
        if not positionals or positionals[0] not in (
                "dump", "version", "help"):
            raise ValueError("aapt2 only runs 'dump' in the gate.")
    elif tool == "steghide":
        if not positionals or positionals[0] != "info":
            raise ValueError("steghide only runs 'info' in the gate.")
    elif tool == "unsquashfs":
        if not flags & {"s", "l", "stat", "list", "ls", "ll", "lc"}:
            raise ValueError(
                "unsquashfs only lists contents in the gate "
                "(-s, -ll, -stat); extraction writes files.")
    elif tool == "tesseract":
        if not positionals or len(positionals) > 2 or (
                len(positionals) == 2 and positionals[1] != "stdout"):
            raise ValueError(
                "tesseract output must go to stdout in the gate.")
    elif tool in ("vol", "volatility3"):
        for pos in positionals:
            if "dump" in pos.lower():
                raise _reject(tool, pos)


def validate_argv(argv: list[str]) -> list[str]:
    if not argv:
        raise ValueError("Command is empty.")
    if not all(isinstance(arg, str) for arg in argv):
        raise ValueError("Command arguments must be text.")
    tool = os.path.basename(argv[0])
    if tool not in ALLOWLIST:
        raise ValueError(
            f"Tool '{tool}' is not on the allowlist. Allowed: {', '.join(sorted(ALLOWLIST))}")
    for arg in argv[1:]:
        if "\x00" in arg:
            raise ValueError("Argument contains a NUL byte.")
    if tool == "exiftool":
        _validate_exiftool(argv[1:])
    else:
        positionals, seen = _parse_flags(tool, argv[1:])
        _validate_special(tool, positionals, seen)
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
