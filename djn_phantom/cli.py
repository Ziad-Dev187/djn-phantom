"""Command-line interface for Djn Phantom. Same core as the web interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from . import agents as agents_mod
from . import cloud_audit as cloud_mod
from . import crawler as crawler_mod
from . import crypto_extra as cryptoextra_mod
from . import ipa as ipa_mod
from . import password_lab as password_mod
from . import pcap as pcap_mod
from . import pwn_lab as pwn_mod
from . import report_builder as report_mod
from . import reverse_lab as reverse_mod
from . import search_backup as search_mod
from . import apk_deep as apkdeep_mod
from . import attack_graph as graph_mod
from . import competition as competition_mod
from . import crypto_advanced as cryptoadv_mod
from . import flashcards as flashcards_mod
from . import firmware as firmware_mod
from . import forensics as forensics_mod
from . import intel as intel_mod
from . import mapping as mapping_mod
from . import ocr as ocr_mod
from . import snippets as snippets_mod
from . import stego as stego_mod
from . import cred_reuse as credreuse_mod
from . import crack as crack_mod
from . import ctfd as ctfd_mod
from . import hexlab
from . import apk_dynamic as apkdyn_mod
from . import hints as hints_mod
from . import httplab as httplab_mod
from . import memory as memory_mod
from . import modes as modes_mod
from . import netmap as netmap_mod
from . import osint as osint_mod
from . import plugins as plugins_mod
from . import recipes as recipes_mod
from . import team as team_mod
from . import training as training_mod
from . import packs as packs_mod
from . import runner as runner_mod
from .apk import analyze_apk_file, report_markdown
from .crypto_lab import (decode_chain, hash_id, jwt_decode, parse_bytes_input,
                         rsa_decrypt, xor_bruteforce)
from .db import STATUS_LABELS, Store
from .integrity import verify_manifest, write_manifest
from .oob import OOBListener, payloads as oob_payloads
from .playbooks import get_playbook, list_playbooks
from .target import (WEB_CHECKLISTS, detect_tools, ffuf_commands,
                     playbooks_for_ports, recon_commands, reverse_shells,
                     validate_target)
from .triage import triage_file
from .writeup import generate_writeup


def _print_json(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2,
                     default=lambda v: str(v)))


def _store(args) -> Store:
    return Store(args.db)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="djn-phantom",
        description="Djn Phantom - CTF operations console for Kali Linux. "
                    "Local only; execution requires explicit confirmation through the safe gate.")
    parser.add_argument("--version", action="version", version=f"djn-phantom {__version__}")
    parser.add_argument("--db", default=None,
                        help="Path to the SQLite database (default: ~/.local/share/djn-phantom/phantom.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="Start the local web interface (127.0.0.1 only)")
    p.add_argument("--port", type=int, default=8765)

    p = sub.add_parser("triage", help="Magic Triage for a file")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("decode", help="Chained decoding (Base64/Base32/Hex/ROT13/Caesar/URL/reverse)")
    p.add_argument("text")

    p = sub.add_parser("hash-id", help="Identify a hash and suggest cracking commands")
    p.add_argument("hash")

    p = sub.add_parser("xor", help="Single-byte XOR brute force")
    p.add_argument("data", help="Hex or plain text input")
    p.add_argument("--encoding", choices=["auto", "hex", "base64", "text"], default="auto")

    p = sub.add_parser("jwt", help="Decode a JWT and list checks")
    p.add_argument("token")

    p = sub.add_parser("rsa", help="RSA assistant (factoring, p/q, d, small exponent)")
    p.add_argument("--n", type=int, required=True)
    p.add_argument("--e", type=int, required=True)
    p.add_argument("--c", type=int, required=True)
    p.add_argument("--p", type=int)
    p.add_argument("--q", type=int)
    p.add_argument("--d", type=int)

    p = sub.add_parser("apk", help="Static APK autopsy")
    p.add_argument("path")
    p.add_argument("--report", help="Write the Markdown report to this path")
    p.add_argument("--redact", action="store_true", help="Redact secrets in the report")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("target", help="Recon plan and service playbooks for an IP/hostname")
    p.add_argument("target")
    p.add_argument("--ports", default="", help="Comma-separated open ports, e.g. 22,80,445")

    p = sub.add_parser("web", help="Print Web Lab checklists")
    p.add_argument("--only", default="", help="Checklist key, e.g. sqli")

    p = sub.add_parser("ffuf", help="Generate ffuf commands for a base URL")
    p.add_argument("url")
    p.add_argument("--wordlist",
                   default="/usr/share/seclists/Discovery/Web-Content/common.txt")

    p = sub.add_parser("shells", help="Generate reverse-shell one-liners")
    p.add_argument("lhost")
    p.add_argument("--lport", type=int, default=4444)

    sub.add_parser("tools", help="Inventory of Kali tools and install commands")

    p = sub.add_parser("integrity", help="Verify tool file integrity (SHA-256 manifest)")
    p.add_argument("--write", action="store_true", help="Generate/refresh the manifest")

    p = sub.add_parser("ctfd", help="CTFd integration (token stored encrypted)")
    cf = p.add_subparsers(dest="action", required=True)
    q = cf.add_parser("config", help="Save base URL and access token")
    q.add_argument("base_url")
    q.add_argument("token")
    cf.add_parser("status", help="Show configuration status")
    q = cf.add_parser("import", help="Import challenges from CTFd")
    q.add_argument("--details", action="store_true")
    cf.add_parser("scoreboard", help="Fetch the scoreboard")
    q = cf.add_parser("submit", help="Submit a flag for an imported challenge")
    q.add_argument("challenge_id", type=int)
    q.add_argument("flag")

    p = sub.add_parser("competition", help="Competition mode")
    cp = p.add_subparsers(dest="action", required=True)
    q = cp.add_parser("set", help="Set name and end time (ISO 8601)")
    q.add_argument("name")
    q.add_argument("ends_at")
    cp.add_parser("summary", help="Countdown and priority queue")

    p = sub.add_parser("pack", help="Challenge pack export/import")
    pk = p.add_subparsers(dest="action", required=True)
    q = pk.add_parser("export", help="Export a challenge pack")
    q.add_argument("challenge_id", type=int)
    q.add_argument("--out", required=True)
    q.add_argument("--flags", action="store_true")
    q.add_argument("--loot", action="store_true")
    q.add_argument("--passphrase", default="")
    q = pk.add_parser("import", help="Import a challenge pack")
    q.add_argument("path")
    q.add_argument("--passphrase", default="")

    p = sub.add_parser("run", help="Run an allowlisted tool (explicit confirmation required)")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--challenge-id", type=int)
    p.add_argument("argv", nargs=argparse.REMAINDER)

    p = sub.add_parser("sandbox", help="Sandboxed execution of an unknown file")
    p.add_argument("path")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--confirm-root", action="store_true")
    p.add_argument("--run", action="store_true", help="Run it (default: print command)")
    p.add_argument("--timeout", type=int, default=60)

    p = sub.add_parser("hex", help="Hex viewer/editor, binary diff, entropy")
    hx = p.add_subparsers(dest="action", required=True)
    q = hx.add_parser("dump")
    q.add_argument("path")
    q.add_argument("--offset", type=int, default=0)
    q.add_argument("--length", type=int, default=4096)
    q = hx.add_parser("edit", help="Write an edited copy")
    q.add_argument("path")
    q.add_argument("offset", type=int)
    q.add_argument("hex_bytes")
    q.add_argument("--out", required=True)
    q = hx.add_parser("diff")
    q.add_argument("a")
    q.add_argument("b")
    q = hx.add_parser("entropy")
    q.add_argument("path")

    p = sub.add_parser("crack", help="Hash cracking job manager")
    ck = p.add_subparsers(dest="action", required=True)
    ck.add_parser("tools", help="Detect john/hashcat and wordlists")
    q = ck.add_parser("add", help="Queue a cracking job")
    q.add_argument("hash")
    q.add_argument("--tool", choices=["john", "hashcat"], default="john")
    q.add_argument("--format", default="")
    q.add_argument("--wordlist", default=crack_mod.DEFAULT_WORDLIST)
    q.add_argument("--challenge-id", type=int)
    ck.add_parser("list", help="List jobs")
    q = ck.add_parser("run", help="Run a queued job")
    q.add_argument("job_id", type=int)
    q.add_argument("--confirm", action="store_true")
    q.add_argument("--timeout", type=int, default=300)

    p = sub.add_parser("similar", help="Seen-this-before similarity search")
    p.add_argument("--challenge-id", type=int)
    p.add_argument("--query", default="")
    p.add_argument("--sha256", default="")

    p = sub.add_parser("playbook", help="Advanced playbooks")
    p.add_argument("key", nargs="?", default="")
    p.add_argument("--target", default="")

    p = sub.add_parser("oob", help="Local out-of-band callback listener")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--allow-remote", action="store_true")


    # ----- v0.3.0 -----
    p = sub.add_parser("team", help="Team LAN synchronisation")
    tm = p.add_subparsers(dest="action", required=True)
    q = tm.add_parser("serve", help="Run the team sync service")
    q.add_argument("--passphrase", required=True)
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--port", type=int, default=8899)
    q.add_argument("--allow-remote", action="store_true")
    q = tm.add_parser("sync", help="Synchronise with a team service")
    q.add_argument("base_url")
    q.add_argument("--passphrase", required=True)
    q.add_argument("--member", required=True)
    q.add_argument("--lock", default="", help="Challenge key to lock")
    q.add_argument("--release", action="store_true")

    p = sub.add_parser("training", help="Built-in training challenges")
    tr = p.add_subparsers(dest="action", required=True)
    tr.add_parser("list", help="List training challenges")
    tr.add_parser("daily", help="Show the daily challenge")
    tr.add_parser("progress", help="XP, badges and skill tree")
    q = tr.add_parser("submit", help="Submit a training flag")
    q.add_argument("key")
    q.add_argument("flag")

    p = sub.add_parser("apk-dynamic", help="Dynamic APK lab templates")
    ad = p.add_subparsers(dest="action", required=True)
    ad.add_parser("tools", help="Detect adb/frida/objection/apktool and others")
    q = ad.add_parser("templates", help="Command templates and Frida scripts")
    q.add_argument("--apk", default="app.apk")
    q.add_argument("--package", default="com.example.app")
    q = ad.add_parser("repack-plan", help="Repack, align and sign plan")
    q.add_argument("--apk", default="app.apk")
    q = ad.add_parser("patch-manifest", help="Patch a decoded manifest")
    q.add_argument("path")
    q.add_argument("--cleartext", action="store_true")
    q.add_argument("--out", default="")

    p = sub.add_parser("http", help="HTTP repeater lab")
    ht = p.add_subparsers(dest="action", required=True)
    q = ht.add_parser("send", help="Send a confirmed request")
    q.add_argument("url")
    q.add_argument("--method", default="GET")
    q.add_argument("--header", action="append", default=[],
                   help="Header as 'Name: value' (repeatable)")
    q.add_argument("--body", default="")
    q.add_argument("--confirm", action="store_true")
    q.add_argument("--challenge-id", type=int)
    ht.add_parser("history", help="List recorded requests")
    q = ht.add_parser("compare", help="Compare two recorded responses")
    q.add_argument("first", type=int)
    q.add_argument("second", type=int)
    q = ht.add_parser("har", help="Import a HAR file (nothing is sent)")
    q.add_argument("path")

    p = sub.add_parser("osint", help="OSINT generators and local lookups")
    os_ = p.add_subparsers(dest="action", required=True)
    for name in ("dorks", "username", "links", "dns"):
        q = os_.add_parser(name)
        q.add_argument("target")
    q = os_.add_parser("exif", help="Extract EXIF GPS from a JPEG")
    q.add_argument("path")

    p = sub.add_parser("hint", help="Graduated hint ladder")
    hn = p.add_subparsers(dest="action", required=True)
    q = hn.add_parser("config", help="Configure the AI provider (key encrypted)")
    q.add_argument("--api-key", default="")
    q.add_argument("--endpoint", default="")
    q.add_argument("--model", default="")
    q = hn.add_parser("get", help="Request a hint")
    q.add_argument("--category", default="misc")
    q.add_argument("--level", type=int, default=1)
    q.add_argument("--context", default="")
    q.add_argument("--consent", action="store_true",
                   help="Consent to sending the context to the provider")

    p = sub.add_parser("plugin", help="Signed plugins")
    pl = p.add_subparsers(dest="action", required=True)
    q = pl.add_parser("example", help="Create and sign the example plugin")
    q.add_argument("path")
    q.add_argument("--key", required=True)
    q = pl.add_parser("sign", help="Sign a plugin directory")
    q.add_argument("path")
    q.add_argument("--key", default="")
    q.add_argument("--ed25519-private", default="")
    q = pl.add_parser("verify", help="Verify a plugin signature")
    q.add_argument("path")
    q.add_argument("--key", default="")
    q = pl.add_parser("run", help="Run a verified plugin")
    q.add_argument("path")
    q.add_argument("--key", default="")
    q.add_argument("--payload", default="{}")
    q.add_argument("--confirm", action="store_true")
    q.add_argument("--timeout", type=int, default=15)
    pl.add_parser("keygen", help="Generate an Ed25519 keypair")

    p = sub.add_parser("netmap", help="Parse nmap XML into a network map")
    p.add_argument("path")
    p.add_argument("--svg", default="", help="Write the SVG diagram to this path")

    p = sub.add_parser("recipe", help="Solver recipes")
    rc = p.add_subparsers(dest="action", required=True)
    rc.add_parser("operations", help="List available operations")
    q = rc.add_parser("run", help="Run a recipe from a JSON step list")
    q.add_argument("steps", help='JSON list, e.g. [{"op":"reverse"}]')
    q.add_argument("input")
    q = rc.add_parser("save", help="Save a recipe")
    q.add_argument("name")
    q.add_argument("steps")
    rc.add_parser("list", help="List saved recipes")
    q = rc.add_parser("export", help="Export a recipe as JSON")
    q.add_argument("name")
    q.add_argument("--out", default="")
    q = rc.add_parser("import", help="Import a recipe JSON file")
    q.add_argument("path")

    p = sub.add_parser("guide", help="Interface mode, glossary and guided steps")
    gd = p.add_subparsers(dest="action", required=True)
    gd.add_parser("glossary", help="Print the glossary")
    gd.add_parser("steps", help="Print guided steps")
    q = gd.add_parser("mode", help="Show or set beginner/pro mode")
    q.add_argument("mode", nargs="?", choices=["beginner", "pro"])

    # ----- v1.0.0 -----
    p = sub.add_parser("agents", help="Parallel specialist AI agents with a critic")
    ag = p.add_subparsers(dest="action", required=True)
    ag.add_parser("list", help="List specialists")
    q = ag.add_parser("run", help="Run the panel (proposals only, consent required)")
    q.add_argument("--challenge-id", type=int)
    q.add_argument("--context", default="")
    q.add_argument("--specialists", default="",
                   help="Comma-separated: web,ad,forensics,crypto,apk")
    q.add_argument("--consent", action="store_true",
                   help="Consent to reviewing/sending the challenge context")

    p = sub.add_parser("graph", help="Attack graph for a challenge (JSON/SVG)")
    p.add_argument("challenge_id", type=int)
    p.add_argument("--xml", default="", help="Optional nmap XML file")
    p.add_argument("--svg", default="", help="Write the SVG diagram to this path")
    p.add_argument("--json-out", default="", help="Write graph JSON to this path")

    p = sub.add_parser("cred-reuse", help="Credential reuse matrix (confirmed, rate-limited)")
    cr = p.add_subparsers(dest="action", required=True)
    for name, help_text in (("plan", "Build a masked plan"),
                            ("run", "Run confirmed attempts"),
                            ("attempts", "List recorded attempts")):
        q = cr.add_parser(name, help=help_text)
        q.add_argument("challenge_id", type=int)
        q.add_argument("--services", default="ssh,ftp,smb,winrm,http")
        q.add_argument("--max-attempts", type=int, default=20)
        q.add_argument("--delay", type=float, default=2.0)
        q.add_argument("--confirm", action="store_true")
    q = cr.add_parser("generate", help="Username/password candidate profiling")
    q.add_argument("--names", default="", help="Comma-separated real names")
    q.add_argument("--words", default="", help="Comma-separated harvested words")

    p = sub.add_parser("apk-deep", help="Deeper dynamic APK automation")
    dp = p.add_subparsers(dest="action", required=True)
    q = dp.add_parser("plan", help="Emulator/device orchestration plan")
    q.add_argument("--apk", default="app.apk")
    q.add_argument("--package", default="com.example.app")
    q.add_argument("--avd", default="")
    q.add_argument("--serial", default="")
    q = dp.add_parser("data-plan", help="Application data extraction plan")
    q.add_argument("--package", default="com.example.app")
    q.add_argument("--serial", default="")
    q = dp.add_parser("memory-script", help="Frida memory-string script and commands")
    q.add_argument("--package", default="com.example.app")
    for name, help_text in (("devices", "Parse adb devices output from a file"),
                            ("ui", "Parse a uiautomator dump file"),
                            ("logcat", "Analyse a logcat capture file"),
                            ("memory", "Analyse Frida memory-string output")):
        q = dp.add_parser(name, help=help_text)
        q.add_argument("path")
        q.add_argument("--package", default="")
    q = dp.add_parser("run", help="Run one confirmed adb/frida step via the safe gate")
    q.add_argument("--confirm", action="store_true")
    q.add_argument("--timeout", type=int, default=60)
    q.add_argument("--challenge-id", type=int)
    q.add_argument("argv", nargs=argparse.REMAINDER)


    # ----- v1.1.0 -----
    p = sub.add_parser("stego", help="Steganography lab (LSB, spectrogram, DTMF, Morse)")
    p.add_argument("path")
    p.add_argument("--svg", default="", help="Write spectrogram SVG (WAV) to this path")
    p.add_argument("--commands", action="store_true", help="Also print external tool commands")

    p = sub.add_parser("forensics", help="Advanced forensics (Volatility/YARA/capa/FLOSS, timeline, IOCs)")
    fo = p.add_subparsers(dest="action", required=True)
    fo.add_parser("tools", help="Detect forensics tools")
    q = fo.add_parser("commands", help="Copy-ready tool commands")
    q.add_argument("--image", default="memory.raw")
    q.add_argument("--rules", default="rules.yar")
    q.add_argument("--target", default="sample.bin")
    q = fo.add_parser("parse", help="Parse tool output from a file")
    q.add_argument("kind", choices=["volatility", "yara", "capa", "floss"])
    q.add_argument("path")
    q = fo.add_parser("iocs", help="Extract IOCs from a text file")
    q.add_argument("path")
    q = fo.add_parser("timeline", help="Build a unified timeline from log/CSV files")
    q.add_argument("paths", nargs="+")
    q.add_argument("--markdown", action="store_true")

    p = sub.add_parser("firmware", help="Firmware lab (signatures, archive inventory, QEMU plan)")
    p.add_argument("path")
    p.add_argument("--arch", default="", help="Also print a QEMU plan for this architecture")

    p = sub.add_parser("crypto-adv", help="Advanced crypto attacks and local laboratories")
    ca = p.add_subparsers(dest="action", required=True)
    q = ca.add_parser("wiener", help="Wiener attack on small RSA private exponent")
    q.add_argument("--n", type=int, required=True); q.add_argument("--e", type=int, required=True)
    q.add_argument("--c", type=int)
    q = ca.add_parser("hastad", help="Hastad broadcast attack (pairs as n:c,n:c,...)")
    q.add_argument("--e", type=int, default=3); q.add_argument("pairs")
    q = ca.add_parser("common-factor", help="Batch GCD over moduli (comma-separated)")
    q.add_argument("moduli")
    q = ca.add_parser("franklin-reiter", help="Franklin-Reiter related-message attack")
    q.add_argument("--n", type=int, required=True); q.add_argument("--e", type=int, default=3)
    q.add_argument("--c1", type=int, required=True); q.add_argument("--c2", type=int, required=True)
    q.add_argument("--a", type=int, default=1); q.add_argument("--b", type=int, required=True)
    q = ca.add_parser("padding-oracle", help="Local padding-oracle laboratory attack")
    q.add_argument("--plaintext", default="phantom{padding_oracle_lab}")
    ca.add_parser("ecb-lab", help="Local ECB cut-and-paste laboratory")
    ca.add_parser("cbc-lab", help="Local CBC bit-flipping laboratory")
    q = ca.add_parser("length-extension", help="MD5/SHA-1 length extension")
    q.add_argument("--algo", choices=["md5", "sha1"], required=True)
    q.add_argument("--hash", required=True); q.add_argument("--original-len", type=int, required=True)
    q.add_argument("--append", required=True); q.add_argument("--secret-len", type=int)
    q.add_argument("--secret-range", default="", help="Inclusive range, e.g. 1-32")

    p = sub.add_parser("mapping", help="MITRE ATT&CK and CWE mapping")
    mp = p.add_subparsers(dest="action", required=True)
    q = mp.add_parser("checklist", help="Mapping for a Web Lab checklist key"); q.add_argument("key")
    q = mp.add_parser("playbook", help="Mapping for an advanced playbook key"); q.add_argument("key")
    q = mp.add_parser("finding", help="Map a free-text finding"); q.add_argument("text")
    q = mp.add_parser("markdown", help="Markdown mapping for a finding"); q.add_argument("text")

    p = sub.add_parser("flashcards", help="Spaced-repetition flashcards (SM-2)")
    fc = p.add_subparsers(dest="action", required=True)
    fc.add_parser("list", help="List cards")
    fc.add_parser("due", help="Cards due for review")
    fc.add_parser("stats", help="Deck statistics")
    q = fc.add_parser("add", help="Add a card")
    q.add_argument("front"); q.add_argument("back"); q.add_argument("--tags", default="")
    q = fc.add_parser("review", help="Review a card with grade 0-5")
    q.add_argument("id", type=int); q.add_argument("grade", type=int)
    q = fc.add_parser("from-notes", help="Generate cards from challenge notes")
    q.add_argument("challenge_id", type=int)
    fc.add_parser("seed", help="Seed the technique deck")
    q = fc.add_parser("export", help="Export deck JSON"); q.add_argument("--out", default="")
    q = fc.add_parser("import", help="Import deck JSON file"); q.add_argument("path")

    p = sub.add_parser("snippets", help="Personal snippet library")
    sn = p.add_subparsers(dest="action", required=True)
    sn.add_parser("list", help="List snippets")
    sn.add_parser("seed", help="Seed example snippets")
    q = sn.add_parser("add", help="Add a snippet")
    q.add_argument("name"); q.add_argument("body")
    q.add_argument("--language", default="shell"); q.add_argument("--tags", default="")
    q.add_argument("--description", default="")
    q = sn.add_parser("search", help="Search snippets"); q.add_argument("query")
    q = sn.add_parser("show", help="Show a snippet"); q.add_argument("name")
    q = sn.add_parser("render", help="Render {{variables}} (JSON object)")
    q.add_argument("name"); q.add_argument("--vars", default="{}")
    q = sn.add_parser("run", help="Run via the safe gate (allowlisted single commands only)")
    q.add_argument("name"); q.add_argument("--vars", default="{}")
    q.add_argument("--confirm", action="store_true")
    q = sn.add_parser("delete", help="Delete a snippet"); q.add_argument("name")
    q = sn.add_parser("export", help="Export snippets JSON"); q.add_argument("--out", default="")
    q = sn.add_parser("import", help="Import snippets JSON file")
    q.add_argument("path"); q.add_argument("--overwrite", action="store_true")

    p = sub.add_parser("ocr", help="OCR an image with tesseract (confirmed, safe gate)")
    p.add_argument("path")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--language", default="eng")

    p = sub.add_parser("intel", help="Shodan/Censys lookup (explicit request only, keys encrypted)")
    it = p.add_subparsers(dest="action", required=True)
    it.add_parser("status", help="Configuration status (never shows keys)")
    q = it.add_parser("config", help="Save provider API key (encrypted)")
    q.add_argument("provider", choices=["shodan", "censys"]); q.add_argument("api_key")
    q.add_argument("--api-id", default="", help="Censys API id")
    q = it.add_parser("shodan-host", help="Shodan host lookup"); q.add_argument("ip")
    q.add_argument("--confirm", action="store_true")
    q = it.add_parser("shodan-search", help="Shodan search"); q.add_argument("query")
    q.add_argument("--confirm", action="store_true")
    q = it.add_parser("censys-host", help="Censys host lookup"); q.add_argument("ip")
    q.add_argument("--confirm", action="store_true")


    # ----- v1.2.0 -----
    p = sub.add_parser("pcap", help="Built-in PCAP/PCAPNG analyzer")
    p.add_argument("path"); p.add_argument("--markdown", action="store_true")
    p.add_argument("--out", default="", help="Write summary Markdown to this path")

    p = sub.add_parser("reverse", help="ELF/PE reverse-engineering lab")
    rv = p.add_subparsers(dest="action", required=True)
    q = rv.add_parser("analyze", help="Analyze an ELF or PE binary"); q.add_argument("path")
    q.add_argument("--templates", action="store_true")
    rv.add_parser("tools", help="Detect objdump/radare2/Ghidra and related tools")
    q = rv.add_parser("compare", help="Compare function fingerprints of two binaries")
    q.add_argument("a"); q.add_argument("b")

    p = sub.add_parser("pwn", help="Pwn lab (cyclic, ROP, shellcode, format string, libc)")
    pw = p.add_subparsers(dest="action", required=True)
    q = pw.add_parser("cyclic", help="Generate a cyclic pattern"); q.add_argument("length", type=int)
    q.add_argument("--n", type=int, default=4)
    q = pw.add_parser("cyclic-find", help="Find offset of a value in the cyclic pattern")
    q.add_argument("value"); q.add_argument("--n", type=int, default=4)
    q = pw.add_parser("rop", help="Find ROP gadgets in a binary"); q.add_argument("path")
    q.add_argument("--arch", default="x86_64"); q.add_argument("--base", default="0")
    q = pw.add_parser("xor-shellcode", help="XOR-encode shellcode avoiding bad characters")
    q.add_argument("hex"); q.add_argument("--badchars", default="00")
    q = pw.add_parser("format-string", help="Format-string leak/write helper")
    q.add_argument("offset", type=int); q.add_argument("--arch", default="x86_64")
    q = pw.add_parser("libc", help="Calculate libc base from a leak")
    q.add_argument("leak"); q.add_argument("symbol")

    p = sub.add_parser("crawler", help="Confirmed same-origin web crawler and API analysis")
    cr = p.add_subparsers(dest="action", required=True)
    q = cr.add_parser("crawl", help="Crawl a challenge target (confirmation required)")
    q.add_argument("url"); q.add_argument("--confirm", action="store_true")
    q.add_argument("--depth", type=int, default=2); q.add_argument("--pages", type=int, default=30)
    q.add_argument("--auth-header", action="append", default=[],
                   help="Authenticated header as 'Name: value' (repeatable)")
    q = cr.add_parser("openapi", help="Analyze an OpenAPI/Swagger JSON document"); q.add_argument("path")
    q = cr.add_parser("graphql", help="Analyze GraphQL introspection JSON, or print the query")
    q.add_argument("path", nargs="?", default="")
    cr.add_parser("graphql-query", help="Print the GraphQL introspection query")

    p = sub.add_parser("password", help="Password policy, mutations, usernames and Markov generation")
    pa = p.add_subparsers(dest="action", required=True)
    q = pa.add_parser("analyze", help="Analyze password strength and policy"); q.add_argument("password")
    q = pa.add_parser("mutate", help="Generate password mutations from words")
    q.add_argument("words", help="Comma-separated base words"); q.add_argument("--limit", type=int, default=200)
    pa.add_parser("rules", help="Print hashcat mutation rules")
    q = pa.add_parser("usernames", help="Generate usernames from real names")
    q.add_argument("names", help="Comma-separated names")
    q = pa.add_parser("markov", help="Generate Markov candidates from training words")
    q.add_argument("training", help="Comma-separated training words")
    q.add_argument("--count", type=int, default=20); q.add_argument("--seed", type=int, default=1)

    p = sub.add_parser("crypto-extra", help="MT19937, LCG, ECC and timing laboratories")
    ce = p.add_subparsers(dest="action", required=True)
    q = ce.add_parser("mt", help="Clone MT19937 from 624 outputs in a file")
    q.add_argument("path"); q.add_argument("--count", type=int, default=10)
    q = ce.add_parser("lcg", help="Crack an LCG from comma-separated states")
    q.add_argument("states"); q.add_argument("--modulus", type=int)
    q = ce.add_parser("ecc", help="Small-subgroup ECC laboratory"); q.add_argument("--secret", type=int, default=12345)
    q = ce.add_parser("timing", help="Analyze timing samples (comma-separated, or two groups with |)")
    q.add_argument("samples")

    p = sub.add_parser("cloud-audit", help="Offline Dockerfile/Kubernetes/Terraform/AWS audit")
    p.add_argument("paths", nargs="+")

    p = sub.add_parser("ipa", help="Static iOS IPA autopsy")
    p.add_argument("path"); p.add_argument("--report", default="")
    p.add_argument("--redact", action="store_true"); p.add_argument("--json", action="store_true")

    p = sub.add_parser("report", help="Professional printable HTML report")
    p.add_argument("--challenge-id", type=int)
    p.add_argument("--title", default="Djn Phantom Security Report")
    p.add_argument("--findings", default="", help="Optional findings JSON file (list)")
    p.add_argument("--out", default="phantom-report.html")
    p.add_argument("--no-redact", action="store_true")

    p = sub.add_parser("search", help="Global search across local records (loot masked)")
    p.add_argument("query"); p.add_argument("--limit", type=int, default=50)

    p = sub.add_parser("backup", help="Encrypted full backup, restore and keyboard shortcuts")
    bk = p.add_subparsers(dest="action", required=True)
    q = bk.add_parser("export", help="Export an encrypted backup")
    q.add_argument("--out", required=True); q.add_argument("--passphrase", required=True)
    q = bk.add_parser("import", help="Restore an encrypted backup")
    q.add_argument("path"); q.add_argument("--passphrase", required=True)
    q.add_argument("--replace", action="store_true")
    q = bk.add_parser("metadata", help="Show backup metadata without decrypting"); q.add_argument("path")
    bk.add_parser("shortcuts", help="List keyboard shortcuts")

    p = sub.add_parser("challenge", help="Manage challenges")
    ch = p.add_subparsers(dest="action", required=True)
    ch.add_parser("list", help="List challenges")
    q = ch.add_parser("add", help="Add a challenge")
    q.add_argument("name")
    q.add_argument("--category", default="misc")
    q.add_argument("--points", type=int, default=0)
    q.add_argument("--flag-format", default="")
    q.add_argument("--target", default="")
    q.add_argument("--tags", default="")
    q = ch.add_parser("show", help="Show a challenge with notes, flags and loot")
    q.add_argument("id", type=int)
    q = ch.add_parser("note", help="Add a note")
    q.add_argument("id", type=int)
    q.add_argument("body")
    q = ch.add_parser("status", help="Set status")
    q.add_argument("id", type=int)
    q.add_argument("status", choices=list(STATUS_LABELS))
    q = ch.add_parser("flag", help="Record a flag (encrypted at rest)")
    q.add_argument("id", type=int)
    q.add_argument("flag")
    q = ch.add_parser("loot", help="Add loot (encrypted at rest)")
    q.add_argument("id", type=int)
    q.add_argument("kind")
    q.add_argument("value")
    q.add_argument("--label", default="")
    q.add_argument("--source", default="")
    q = ch.add_parser("writeup", help="Generate a Markdown writeup")
    q.add_argument("id", type=int)
    q.add_argument("--redact", action="store_true")
    q.add_argument("--out", help="Write to this file instead of stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


def _dispatch(args) -> int:
    cmd = args.command
    if cmd == "serve":
        from .server import create_server
        store = _store(args)
        integrity = verify_manifest()
        if integrity["status"] == "tampered":
            print(f"Warning: {integrity['message']}", file=sys.stderr)
        server = create_server(store, port=args.port)
        print("Djn Phantom web interface (local only).", flush=True)
        print(f"Open: http://127.0.0.1:{args.port}/?token={server.session_token}", flush=True)
        print("Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            server.server_close()
            store.close()
        return 0
    if cmd == "triage":
        result = triage_file(args.path)
        if args.json:
            _print_json(result)
        else:
            print(f"{result['filename']}: {result['type']} "
                  f"({result['size']} bytes, entropy {result['entropy']})")
            print(f"SHA-256: {result['sha256']}")
            print(f"Suggested category: {result['suggested_category']}")
            if result["possible_flags"]:
                print("Possible flags:", ", ".join(result["possible_flags"]))
            for step in result["next_steps"]:
                print(f"- {step}")
        return 0
    if cmd == "decode":
        _print_json(decode_chain(args.text))
        return 0
    if cmd == "hash-id":
        _print_json(hash_id(args.hash))
        return 0
    if cmd == "xor":
        raw = parse_bytes_input(args.data, args.encoding)
        _print_json({"results": xor_bruteforce(raw)})
        return 0
    if cmd == "jwt":
        _print_json(jwt_decode(args.token))
        return 0
    if cmd == "rsa":
        _print_json(rsa_decrypt(args.n, args.e, args.c, p=args.p, q=args.q, d=args.d))
        return 0
    if cmd == "apk":
        analysis = analyze_apk_file(args.path)
        if args.report:
            with open(args.report, "w", encoding="utf-8") as fh:
                fh.write(report_markdown(analysis, redact=args.redact))
            print(f"Report written to {args.report}")
        if args.json:
            _print_json(analysis)
        elif not args.report:
            print(report_markdown(analysis, redact=args.redact))
        return 0
    if cmd == "target":
        validate_target(args.target)
        ports = [int(p) for p in args.ports.split(",") if p.strip()]
        print(f"Recon plan for {args.target} (commands are for copying; "
              "nothing is executed automatically):\n")
        for stage in recon_commands(args.target):
            print(f"[{stage['stage']}] {stage['note']}\n  {stage['command']}")
        for pb in playbooks_for_ports(ports, args.target):
            print(f"\nPort {pb['port']} - {pb['service']}")
            for item in pb["checklist"]:
                print(f"  - {item}")
            for command in pb["commands"]:
                print(f"  $ {command}")
        return 0
    if cmd == "web":
        checklists = WEB_CHECKLISTS
        if args.only:
            if args.only not in checklists:
                raise ValueError(f"Unknown checklist '{args.only}'. "
                                 f"Available: {', '.join(checklists)}")
            checklists = {args.only: checklists[args.only]}
        for key, checklist in checklists.items():
            print(f"\n## {checklist['title']} ({key})")
            for item in checklist["items"]:
                print(f"- {item}")
        return 0
    if cmd == "ffuf":
        for entry in ffuf_commands(args.url, wordlist=args.wordlist):
            print(f"[{entry['title']}]\n  {entry['command']}")
        return 0
    if cmd == "shells":
        for shell in reverse_shells(args.lhost, args.lport):
            print(f"[{shell['name']}]\n  {shell['command']}")
        return 0
    if cmd == "tools":
        for tool in detect_tools():
            status = tool["path"] if tool["installed"] else f"missing -> {tool['install_command']}"
            print(f"{tool['name']:<24} {tool['category']:<16} {status}")
        return 0
    if cmd == "integrity":
        if args.write:
            path = write_manifest()
            print(f"Integrity manifest written to {path}")
        _print_json(verify_manifest())
        return 0
    if cmd in ("ctfd", "competition", "pack", "crack", "similar"):
        store = _store(args)
        try:
            return _v020_store_commands(store, args)
        finally:
            store.close()
    if cmd == "run":
        argv = [a for a in args.argv if a != "--"]
        store = _store(args) if args.challenge_id else None
        try:
            result = runner_mod.run_allowlisted(
                argv, confirm=args.confirm, timeout=args.timeout,
                store=store, challenge_id=args.challenge_id)
        finally:
            if store:
                store.close()
        print(result["output"], end="" if result["output"].endswith("\n") else "\n")
        if result["flags_found"]:
            print("Flags found:", ", ".join(result["flags_found"]))
        return 0 if result["returncode"] in (0, None) else int(result["returncode"])
    if cmd == "sandbox":
        if args.run:
            _print_json(runner_mod.run_sandboxed(
                args.path, confirm=args.confirm, confirm_root=args.confirm_root,
                timeout=args.timeout))
        else:
            built = runner_mod.build_sandbox_command(
                args.path, confirm=args.confirm, confirm_root=args.confirm_root)
            for warning in built["warnings"]:
                print(f"Warning: {warning}")
            print(built["command"])
        return 0
    if cmd == "hex":
        return _hex(args)
    if cmd == "playbook":
        if not args.key:
            for pb in list_playbooks():
                print(f"{pb['key']:<22} {pb['title']}")
            return 0
        pb = get_playbook(args.key, args.target)
        print(f"## {pb['title']}")
        for item in pb["items"]:
            print(f"- {item}")
        for command in pb["commands"]:
            print(f"  $ {command}")
        return 0
    if cmd == "oob":
        store = _store(args)
        listener = OOBListener(store=store, host=args.host, port=args.port,
                               allow_remote=args.allow_remote)
        status = listener.start()
        if status["warning"]:
            print(status["warning"], file=sys.stderr)
        print(f"OOB listener: {status['base_url']}")
        for entry in oob_payloads(status["base_url"]):
            print(f"[{entry['name']}] {entry['payload']}")
        print("Press Ctrl+C to stop. Hits are recorded in the database.")
        try:
            import time
            seen = 0
            while True:
                time.sleep(1)
                while seen < len(listener.hits):
                    hit = listener.hits[seen]
                    seen += 1
                    print(f"HIT {hit['method']} {hit['path']}?{hit['query']} "
                          f"from {hit['remote']}", flush=True)
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            listener.stop()
            store.close()
        return 0
    if cmd in ("team", "training", "apk-dynamic", "http", "osint", "hint",
               "plugin", "netmap", "recipe", "guide"):
        return _v030(args)
    if cmd in ("agents", "graph", "cred-reuse", "apk-deep"):
        return _v100(args)
    if cmd in ("stego", "forensics", "firmware", "crypto-adv", "mapping",
               "flashcards", "snippets", "ocr", "intel"):
        return _v110(args)
    if cmd in ("pcap", "reverse", "pwn", "crawler", "password",
               "crypto-extra", "cloud-audit", "ipa", "report", "search",
               "backup"):
        return _v120(args)
    if cmd == "challenge":
        store = _store(args)
        try:
            return _challenge(store, args)
        finally:
            store.close()
    return 2


def _v100(args) -> int:
    from pathlib import Path
    cmd, action = args.command, getattr(args, "action", "")
    if cmd == "agents" and action == "list":
        _print_json({"specialists": agents_mod.list_specialists()})
        return 0
    if cmd == "apk-deep" and action in ("plan", "data-plan", "memory-script",
                                        "devices", "ui", "logcat", "memory"):
        if action == "plan":
            _print_json(apkdeep_mod.emulator_plan(
                avd=args.avd, apk_path=args.apk, package=args.package,
                serial=args.serial))
        elif action == "data-plan":
            _print_json(apkdeep_mod.data_extraction_plan(
                package=args.package, serial=args.serial))
        elif action == "memory-script":
            plan = apkdeep_mod.frida_memory_plan(package=args.package)
            print(plan["script"])
            for command in plan["commands"]:
                print(f"  $ {command}")
            print(plan["note"])
        else:
            text = Path(args.path).read_text(encoding="utf-8", errors="replace")
            if action == "devices":
                _print_json({"devices": apkdeep_mod.parse_adb_devices(text)})
            elif action == "ui":
                _print_json(apkdeep_mod.parse_ui_dump(text))
            elif action == "logcat":
                _print_json(apkdeep_mod.analyse_logcat(text, package=args.package))
            else:
                _print_json(apkdeep_mod.analyse_memory_strings(text))
        return 0
    if cmd == "cred-reuse" and action == "generate":
        _print_json({
            "usernames": credreuse_mod.generate_usernames(
                [n for n in args.names.split(",") if n.strip()]),
            "password_mutations": credreuse_mod.mutate_words(
                [w for w in args.words.split(",") if w.strip()])})
        return 0

    store = _store(args)
    try:
        if cmd == "agents":  # run
            specialists = [s.strip() for s in args.specialists.split(",")
                           if s.strip()] or None
            _print_json(agents_mod.run_panel(
                store, challenge_id=args.challenge_id,
                context=args.context, specialists=specialists,
                consent=args.consent))
        elif cmd == "graph":
            network = None
            if args.xml:
                network = netmap_mod.parse_nmap_xml(
                    Path(args.xml).read_bytes())
            graph = graph_mod.build_graph(store, args.challenge_id,
                                          network=network)
            if args.svg:
                Path(args.svg).write_text(graph_mod.render_svg(graph),
                                          encoding="utf-8")
                print(f"SVG attack graph written to {args.svg}")
            if args.json_out:
                Path(args.json_out).write_text(
                    json.dumps(graph, indent=2), encoding="utf-8")
                print(f"Graph JSON written to {args.json_out}")
            _print_json(graph)
        elif cmd == "cred-reuse":
            services = [s.strip() for s in args.services.split(",")
                        if s.strip()]
            if action == "plan":
                plan = credreuse_mod.build_plan(
                    store, args.challenge_id, services=services,
                    max_attempts=args.max_attempts,
                    delay_seconds=args.delay)
                for attempt in plan["attempts"]:
                    attempt.pop("command", None)
                _print_json({"plan": plan})
            elif action == "run":
                _print_json(credreuse_mod.run_plan(
                    store, args.challenge_id, services=services,
                    confirm=args.confirm, max_attempts=args.max_attempts,
                    delay_seconds=args.delay))
            else:
                _print_json({"attempts": credreuse_mod.list_attempts(
                    store, args.challenge_id)})
        elif cmd == "apk-deep":  # run
            argv = [a for a in args.argv if a != "--"]
            result = apkdeep_mod.execute_step(
                argv, confirm=args.confirm, timeout=args.timeout,
                store=store, challenge_id=args.challenge_id)
            print(result.get("output", ""), end="")
            if result.get("flags_found"):
                print("Flags found:", ", ".join(result["flags_found"]))
        return 0
    finally:
        store.close()


def _v030(args) -> int:
    cmd, action = args.command, getattr(args, "action", "")
    if cmd == "team" and action == "serve":
        server = team_mod.TeamServer((args.host, args.port), args.passphrase,
                                     allow_remote=args.allow_remote)
        if server.warning:
            print(server.warning, file=sys.stderr)
        print(f"Team sync service on http://{args.host}:{args.port} "
              "(encrypted, passphrase-authenticated). Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            server.server_close()
        return 0
    if cmd == "apk-dynamic":
        if action == "tools":
            _print_json({"tools": apkdyn_mod.detect_tools()})
        elif action == "templates":
            _print_json({"commands": apkdyn_mod.command_templates(args.apk, args.package),
                         "frida_scripts": apkdyn_mod.FRIDA_SCRIPTS,
                         "network_config": apkdyn_mod.network_security_config()})
        elif action == "repack-plan":
            _print_json(apkdyn_mod.repack_plan(args.apk))
        elif action == "patch-manifest":
            from pathlib import Path
            patched = apkdyn_mod.patch_manifest_text(
                Path(args.path).read_text(encoding="utf-8"),
                cleartext=args.cleartext)
            if args.out:
                Path(args.out).write_text(patched, encoding="utf-8")
                print(f"Patched manifest written to {args.out}")
            else:
                print(patched)
        return 0
    if cmd == "osint" and action != "dns":
        if action == "dorks":
            _print_json({"results": osint_mod.google_dorks(args.target)})
        elif action == "username":
            _print_json({"results": osint_mod.username_links(args.target)})
        elif action == "links":
            _print_json({"results": osint_mod.reference_links(args.target)})
        elif action == "exif":
            from pathlib import Path
            _print_json(osint_mod.exif_gps(Path(args.path).read_bytes()))
        return 0
    if cmd == "plugin":
        if action == "example":
            _print_json(plugins_mod.write_example_plugin(args.path, args.key))
        elif action == "sign":
            _print_json(plugins_mod.sign_plugin(
                args.path, hmac_key=args.key,
                ed25519_private_hex=args.ed25519_private))
        elif action == "verify":
            _print_json(plugins_mod.verify_plugin(args.path, hmac_key=args.key))
        elif action == "run":
            if not args.confirm:
                raise ValueError("Running a plugin requires --confirm.")
            _print_json(plugins_mod.run_plugin(
                args.path, json.loads(args.payload), hmac_key=args.key,
                timeout=args.timeout))
        elif action == "keygen":
            _print_json(plugins_mod.generate_ed25519_keypair())
        return 0
    if cmd == "netmap":
        from pathlib import Path
        network = netmap_mod.parse_nmap_xml(Path(args.path).read_bytes())
        if args.svg:
            Path(args.svg).write_text(netmap_mod.render_svg(network),
                                      encoding="utf-8")
            print(f"SVG network map written to {args.svg}")
        _print_json(network)
        return 0
    if cmd == "recipe" and action in ("operations", "run"):
        if action == "operations":
            _print_json({"operations": recipes_mod.list_operations()})
        else:
            _print_json(recipes_mod.run_recipe(json.loads(args.steps), args.input))
        return 0
    if cmd == "guide" and action in ("glossary", "steps"):
        if action == "glossary":
            for term, definition in modes_mod.GLOSSARY.items():
                print(f"{term}: {definition}")
        else:
            for module, steps in modes_mod.GUIDED_STEPS.items():
                print(f"\n{module}:")
                for step in steps:
                    print(f"  - {step}")
        return 0

    store = _store(args)
    try:
        if cmd == "team":  # sync
            locks = {}
            if args.lock:
                locks[args.lock] = "release" if args.release else "acquire"
            payload = {**team_mod.export_state(store), "locks": locks}
            merged = team_mod.sync_with_server(
                args.base_url, args.passphrase, args.member, payload)
            _print_json({"merged": merged,
                         "applied": team_mod.apply_state(store, merged)})
        elif cmd == "training":
            if action == "list":
                _print_json({"challenges": training_mod.list_challenges(store)})
            elif action == "daily":
                _print_json(training_mod.daily_challenge())
            elif action == "progress":
                _print_json(training_mod.progress(store))
            elif action == "submit":
                _print_json(training_mod.submit(store, args.key, args.flag))
        elif cmd == "http":
            if action == "send":
                headers = {}
                for item in args.header:
                    name, _, value = item.partition(":")
                    headers[name.strip()] = value.strip()
                _print_json(httplab_mod.send_request(
                    args.method, args.url, headers=headers, body=args.body,
                    confirm=args.confirm, store=store,
                    challenge_id=args.challenge_id))
            elif action == "history":
                _print_json({"history": httplab_mod.list_history(store)})
            elif action == "compare":
                history = {h["id"]: h
                           for h in httplab_mod.list_history(store, 200)}
                if args.first not in history or args.second not in history:
                    raise ValueError("Both history ids must exist.")
                _print_json(httplab_mod.compare_responses(
                    history[args.first], history[args.second]))
            elif action == "har":
                from pathlib import Path
                _print_json({"requests": httplab_mod.import_har(
                    Path(args.path).read_bytes())})
        elif cmd == "osint":  # dns
            _print_json(osint_mod.dns_lookup(args.target))
        elif cmd == "hint":
            if action == "config":
                _print_json(hints_mod.configure(
                    store, args.api_key, args.endpoint, args.model))
            else:
                _print_json(hints_mod.get_hint(
                    store, category=args.category, level=args.level,
                    context=args.context, include_context=args.consent))
        elif cmd == "recipe":
            if action == "save":
                _print_json(recipes_mod.save_recipe(
                    store, args.name, json.loads(args.steps)))
            elif action == "list":
                _print_json({"recipes": recipes_mod.list_recipes(store)})
            elif action == "export":
                exported = recipes_mod.export_recipe(store, args.name)
                if args.out:
                    from pathlib import Path
                    Path(args.out).write_text(json.dumps(exported, indent=2),
                                              encoding="utf-8")
                    print(f"Recipe written to {args.out}")
                else:
                    _print_json(exported)
            elif action == "import":
                from pathlib import Path
                _print_json(recipes_mod.import_recipe(
                    store, json.loads(Path(args.path).read_text(encoding="utf-8"))))
        elif cmd == "guide":  # mode
            if args.mode:
                _print_json(modes_mod.set_mode(store, args.mode))
            else:
                _print_json(modes_mod.get_mode(store))
        return 0
    finally:
        store.close()


def _v020_store_commands(store: Store, args) -> int:
    cmd, action = args.command, getattr(args, "action", "")
    if cmd == "ctfd":
        if action == "config":
            _print_json(ctfd_mod.configure(store, args.base_url, args.token))
        elif action == "status":
            _print_json(ctfd_mod.config_status(store))
        elif action == "import":
            _print_json(ctfd_mod.import_challenges(
                store, ctfd_mod.client_from_store(store), fetch_details=args.details))
        elif action == "scoreboard":
            _print_json({"scoreboard": ctfd_mod.client_from_store(store).scoreboard()})
        elif action == "submit":
            _print_json(ctfd_mod.submit_and_record(
                store, ctfd_mod.client_from_store(store), args.challenge_id, args.flag))
        return 0
    if cmd == "competition":
        if action == "set":
            _print_json(competition_mod.set_competition(store, args.name, args.ends_at))
        else:
            _print_json(competition_mod.summary(store))
        return 0
    if cmd == "pack":
        if action == "export":
            pack = packs_mod.export_pack(store, args.challenge_id,
                                         include_flags=args.flags,
                                         include_loot=args.loot,
                                         passphrase=args.passphrase)
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(pack, fh, indent=2)
            print(f"Pack written to {args.out}"
                  f"{' (encrypted)' if args.passphrase else ''}")
        else:
            with open(args.path, encoding="utf-8") as fh:
                pack = json.load(fh)
            cid = packs_mod.import_pack(store, pack, passphrase=args.passphrase)
            print(f"Pack imported as challenge id {cid}.")
        return 0
    if cmd == "crack":
        if action == "tools":
            _print_json(crack_mod.detect_crackers())
        elif action == "add":
            job_id = crack_mod.create_job(
                store, args.hash, tool=args.tool, hash_format=args.format,
                wordlist=args.wordlist, challenge_id=args.challenge_id)
            print(f"Crack job queued with id {job_id}.")
        elif action == "list":
            for job in crack_mod.list_jobs(store):
                print(f"#{job['id']} [{job['status']}] {job['tool']} "
                      f"{job['hash_format'] or '-'} cracked={job['cracked'] or '-'}")
        elif action == "run":
            _print_json(crack_mod.run_job(store, args.job_id,
                                          confirm=args.confirm,
                                          timeout=args.timeout))
        return 0
    if cmd == "similar":
        _print_json({"similar": memory_mod.similar(
            store, challenge_id=args.challenge_id, query=args.query,
            sha256=args.sha256)})
        return 0
    return 2


def _hex(args) -> int:
    import base64 as _b64
    from pathlib import Path
    if args.action == "dump":
        result = hexlab.hexdump(Path(args.path).read_bytes(),
                                offset=args.offset, length=args.length)
        for row in result["rows"]:
            print(f"{row['offset']:08x}  {row['hex']:<47}  {row['ascii']}")
        print(f"SHA-256: {result['sha256']}")
        return 0
    if args.action == "edit":
        result = hexlab.apply_edits(
            Path(args.path).read_bytes(),
            [{"offset": args.offset, "hex": args.hex_bytes}])
        Path(args.out).write_bytes(_b64.b64decode(result["data_base64"]))
        print(f"Edited copy written to {args.out}")
        print(f"SHA-256 before: {result['sha256_before']}")
        print(f"SHA-256 after:  {result['sha256_after']}")
        return 0
    if args.action == "diff":
        _print_json(hexlab.binary_diff(Path(args.a).read_bytes(),
                                       Path(args.b).read_bytes()))
        return 0
    if args.action == "entropy":
        result = hexlab.entropy_profile(Path(args.path).read_bytes())
        print(f"Overall entropy: {result['overall']} bits/byte")
        print(result["ascii_chart"])
        return 0
    return 2


def _challenge(store: Store, args) -> int:
    action = args.action
    if action == "list":
        challenges = store.list_challenges()
        if not challenges:
            print("No challenges yet. Add one with: djn-phantom challenge add \"Name\"")
        for ch in challenges:
            print(f"#{ch['id']} [{STATUS_LABELS.get(ch['status'], ch['status'])}] "
                  f"{ch['name']} ({ch['category']}, {ch['points']} pts)"
                  f"{' target=' + ch['target'] if ch['target'] else ''}")
        return 0
    if action == "add":
        cid = store.add_challenge(args.name, category=args.category, points=args.points,
                                  flag_format=args.flag_format, target=args.target, tags=args.tags)
        print(f"Challenge created with id {cid}.")
        return 0
    if action == "show":
        _print_json({"challenge": store.require_challenge(args.id),
                     "notes": store.list_notes(args.id),
                     "flags": store.list_flags(args.id),
                     "loot": store.list_loot(args.id),
                     "timeline": store.list_timeline(args.id)})
        return 0
    if action == "note":
        store.add_note(args.id, args.body)
        print("Note added.")
        return 0
    if action == "status":
        store.update_status(args.id, args.status)
        print(f"Status updated to {STATUS_LABELS[args.status]}.")
        return 0
    if action == "flag":
        result = store.add_flag_attempt(args.id, args.flag)
        print("This flag is already recorded." if result["duplicate"]
              else "Flag recorded (encrypted at rest).")
        return 0
    if action == "loot":
        store.add_loot(args.id, args.kind, args.value, label=args.label, source=args.source)
        print("Loot recorded (encrypted at rest).")
        return 0
    if action == "writeup":
        text = generate_writeup(store, args.id, redact=args.redact)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"Writeup written to {args.out}")
        else:
            print(text)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())


def _v110(args) -> int:
    from pathlib import Path
    cmd, action = args.command, getattr(args, "action", "")
    if cmd == "stego":
        result = stego_mod.analyze_stego_file(args.path)
        if args.svg:
            Path(args.svg).write_text(
                stego_mod.spectrogram_svg(Path(args.path).read_bytes()),
                encoding="utf-8")
            print(f"Spectrogram SVG written to {args.svg}")
        if args.commands:
            result = {**result, "tools": stego_mod.detect_stego_tools(),
                      "commands": stego_mod.stego_commands(args.path)}
        _print_json(result)
        return 0
    if cmd == "forensics":
        if action == "tools":
            _print_json({"tools": forensics_mod.detect_forensics_tools()})
        elif action == "commands":
            _print_json({
                "volatility": forensics_mod.volatility_commands(args.image),
                "yara": forensics_mod.yara_commands(args.rules, args.target),
                "capa": forensics_mod.capa_commands(args.target),
                "floss": forensics_mod.floss_commands(args.target)})
        elif action == "parse":
            text = Path(args.path).read_text(encoding="utf-8", errors="replace")
            parser = {"volatility": forensics_mod.parse_volatility_output,
                      "yara": forensics_mod.parse_yara_output,
                      "capa": forensics_mod.parse_capa_output,
                      "floss": forensics_mod.parse_floss_output}[args.kind]
            _print_json(parser(text))
        elif action == "iocs":
            text = Path(args.path).read_text(encoding="utf-8", errors="replace")
            _print_json(forensics_mod.extract_iocs(text))
        else:  # timeline
            sources = []
            for path in args.paths:
                content = Path(path).read_text(encoding="utf-8", errors="replace")
                fmt = "csv" if path.lower().endswith(".csv") else "text"
                sources.append({"name": path, "format": fmt, "content": content})
            timeline = forensics_mod.build_timeline(sources)
            if args.markdown:
                print(forensics_mod.timeline_markdown(timeline["events"]))
            else:
                _print_json(timeline)
        return 0
    if cmd == "firmware":
        result = firmware_mod.analyze_firmware_file(args.path)
        if args.arch:
            result = {**result, "qemu_plan": firmware_mod.qemu_plan(args.arch)}
        _print_json(result)
        return 0
    if cmd == "crypto-adv":
        if action == "wiener":
            _print_json(cryptoadv_mod.rsa_wiener(args.n, args.e, c=args.c))
        elif action == "hastad":
            pairs = []
            for part in args.pairs.split(","):
                n_text, c_text = part.split(":")
                pairs.append((int(n_text), int(c_text)))
            _print_json(cryptoadv_mod.rsa_hastad(pairs, args.e))
        elif action == "common-factor":
            moduli = [int(x) for x in args.moduli.split(",") if x.strip()]
            _print_json({"results": cryptoadv_mod.rsa_common_factor(moduli)})
        elif action == "franklin-reiter":
            _print_json(cryptoadv_mod.rsa_franklin_reiter(
                args.n, args.e, args.c1, args.c2, args.a, args.b))
        elif action == "padding-oracle":
            oracle = cryptoadv_mod.make_lab_oracle(args.plaintext)
            result = cryptoadv_mod.padding_oracle_attack(
                oracle, oracle.iv, oracle.ciphertext)
            _print_json({"laboratory": oracle.info(), "attack": result})
        elif action == "ecb-lab":
            _print_json(cryptoadv_mod.ecb_forge_admin_result(cryptoadv_mod.EcbLab()))
        elif action == "cbc-lab":
            _print_json(cryptoadv_mod.cbc_bitflip_admin_result(cryptoadv_mod.CbcLab()))
        else:  # length-extension
            secret_range = None
            if args.secret_range:
                low, high = args.secret_range.split("-")
                secret_range = (int(low), int(high))
            _print_json(cryptoadv_mod.length_extension(
                args.algo, args.hash, args.original_len, args.append,
                secret_len=args.secret_len, secret_len_range=secret_range))
        return 0
    if cmd == "mapping":
        if action == "checklist":
            _print_json(mapping_mod.map_checklist(args.key))
        elif action == "playbook":
            _print_json(mapping_mod.map_playbook(args.key))
        elif action == "finding":
            _print_json({"entries": mapping_mod.map_finding(args.text)})
        else:
            print(mapping_mod.mapping_markdown(mapping_mod.map_finding(args.text)))
        return 0
    if cmd == "ocr":
        _print_json(ocr_mod.ocr_image_file(
            args.path, confirm=args.confirm, language=args.language))
        return 0

    store = _store(args)
    try:
        if cmd == "flashcards":
            if action == "list":
                _print_json({"cards": flashcards_mod.list_cards(store)})
            elif action == "due":
                _print_json({"cards": flashcards_mod.due_cards(store),
                             "stats": flashcards_mod.stats(store)})
            elif action == "stats":
                _print_json(flashcards_mod.stats(store))
            elif action == "add":
                cid = flashcards_mod.add_card(store, args.front, args.back,
                                              tags=args.tags)
                _print_json({"id": cid, "card": flashcards_mod.get_card(store, cid)})
            elif action == "review":
                _print_json(flashcards_mod.review_card(store, args.id, args.grade))
            elif action == "from-notes":
                _print_json(flashcards_mod.generate_from_notes(store, args.challenge_id))
            elif action == "seed":
                _print_json(flashcards_mod.generate_from_techniques(store))
            elif action == "export":
                text = flashcards_mod.export_json(store)
                if args.out:
                    Path(args.out).write_text(text, encoding="utf-8")
                    print(f"Flashcards exported to {args.out}")
                else:
                    print(text)
            else:  # import
                _print_json(flashcards_mod.import_json(
                    store, Path(args.path).read_text(encoding="utf-8")))
        elif cmd == "snippets":
            if action == "list":
                _print_json({"snippets": snippets_mod.list_snippets(store)})
            elif action == "seed":
                _print_json(snippets_mod.seed_snippets(store))
            elif action == "add":
                sid = snippets_mod.add_snippet(
                    store, args.name, args.body, language=args.language,
                    tags=args.tags, description=args.description)
                _print_json({"id": sid,
                             "snippet": snippets_mod.require_snippet(store, sid)})
            elif action == "search":
                _print_json({"snippets": snippets_mod.search_snippets(store, args.query)})
            elif action == "show":
                _print_json(snippets_mod.require_snippet(store, args.name))
            elif action == "render":
                _print_json(snippets_mod.render_snippet(
                    snippets_mod.require_snippet(store, args.name),
                    json.loads(args.vars)))
            elif action == "run":
                _print_json(snippets_mod.run_snippet(
                    store, args.name, json.loads(args.vars), confirm=args.confirm))
            elif action == "delete":
                _print_json({"deleted": snippets_mod.delete_snippet(store, args.name)})
            elif action == "export":
                text = snippets_mod.export_json(store)
                if args.out:
                    Path(args.out).write_text(text, encoding="utf-8")
                    print(f"Snippets exported to {args.out}")
                else:
                    print(text)
            else:  # import
                _print_json(snippets_mod.import_json(
                    store, Path(args.path).read_text(encoding="utf-8"),
                    overwrite=args.overwrite))
        elif cmd == "intel":
            if action == "status":
                _print_json(intel_mod.config_status(store))
            elif action == "config":
                _print_json(intel_mod.configure(
                    store, args.provider, args.api_key, api_id=args.api_id))
            elif action == "shodan-host":
                _print_json(intel_mod.shodan_host(store, args.ip,
                                                  confirm=args.confirm))
            elif action == "shodan-search":
                _print_json(intel_mod.shodan_search(store, args.query,
                                                    confirm=args.confirm))
            else:
                _print_json(intel_mod.censys_host(store, args.ip,
                                                  confirm=args.confirm))
        return 0
    finally:
        store.close()


def _jsonable(value):
    if isinstance(value, bytes):
        return {"hex": value.hex(), "text": value.decode("utf-8", "replace")}
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def _v120(args) -> int:
    from pathlib import Path
    cmd, action = args.command, getattr(args, "action", "")
    if cmd == "pcap":
        result = pcap_mod.analyze_pcap_bytes(Path(args.path).read_bytes(),
                                             Path(args.path).name)
        markdown = pcap_mod.summary_markdown(result)
        if args.out:
            Path(args.out).write_text(markdown, encoding="utf-8")
            print(f"PCAP summary written to {args.out}")
        print(markdown if args.markdown else json.dumps(
            _jsonable(result), ensure_ascii=False, indent=2, default=str))
        return 0
    if cmd == "reverse":
        if action == "tools":
            _print_json({"tools": reverse_mod.detect_reverse_tools()})
        elif action == "compare":
            _print_json(reverse_mod.compare_function_fingerprints(
                Path(args.a).read_bytes(), Path(args.b).read_bytes()))
        else:
            result = reverse_mod.analyze_binary_bytes(
                Path(args.path).read_bytes(), Path(args.path).name)
            if args.templates:
                result = {**result, "tools": reverse_mod.detect_reverse_tools(),
                          "templates": reverse_mod.tool_templates(args.path)}
            _print_json(_jsonable(result))
        return 0
    if cmd == "pwn":
        if action == "cyclic":
            print(pwn_mod.cyclic(args.length, n=args.n).decode("latin-1"))
        elif action == "cyclic-find":
            value = int(args.value, 0) if args.value.lower().startswith("0x") else args.value
            _print_json({"offset": pwn_mod.cyclic_find(value, n=args.n)})
        elif action == "rop":
            _print_json({"gadgets": pwn_mod.find_rop_gadgets(
                Path(args.path).read_bytes(), arch=args.arch,
                base=int(args.base, 0))})
        elif action == "xor-shellcode":
            _print_json(_jsonable(pwn_mod.xor_encode_shellcode(
                bytes.fromhex(args.hex), bytes.fromhex(args.badchars))))
        elif action == "format-string":
            _print_json(_jsonable(pwn_mod.format_string_helper(
                args.offset, arch=args.arch)))
        else:
            _print_json(pwn_mod.libc_leak_calc(int(args.leak, 0), args.symbol))
        return 0
    if cmd == "crawler":
        if action == "crawl":
            auth = {}
            for item in args.auth_header:
                name, _, value = item.partition(":")
                auth[name.strip()] = value.strip()
            _print_json(crawler_mod.crawl(
                args.url, confirm=args.confirm, max_depth=args.depth,
                max_pages=args.pages, auth_headers=auth or None))
        elif action == "openapi":
            _print_json(crawler_mod.analyze_openapi(
                Path(args.path).read_text(encoding="utf-8")))
        elif action == "graphql" and args.path:
            _print_json(crawler_mod.analyze_graphql_introspection(
                Path(args.path).read_text(encoding="utf-8")))
        else:
            print(crawler_mod.graphql_introspection_query())
        return 0
    if cmd == "password":
        if action == "analyze":
            _print_json(password_mod.analyze_password(args.password))
        elif action == "mutate":
            _print_json({"candidates": password_mod.mutate_passwords(
                [w.strip() for w in args.words.split(",") if w.strip()],
                limit=args.limit)})
        elif action == "rules":
            print(password_mod.hashcat_rules_text())
        elif action == "usernames":
            _print_json({"usernames": password_mod.usernames_from_names(
                [n.strip() for n in args.names.split(",") if n.strip()])})
        else:
            _print_json({"candidates": password_mod.markov_generate(
                [w.strip() for w in args.training.split(",") if w.strip()],
                count=args.count, seed=args.seed)})
        return 0
    if cmd == "crypto-extra":
        if action == "mt":
            text = Path(args.path).read_text(encoding="utf-8", errors="replace")
            outputs = [int(x, 0) for x in text.replace(",", " ").split()]
            _print_json({"next_outputs": cryptoextra_mod.clone_from_outputs(
                outputs, count=args.count)})
        elif action == "lcg":
            _print_json(cryptoextra_mod.crack_lcg(
                [int(x.strip(), 0) for x in args.states.split(",") if x.strip()],
                modulus=args.modulus))
        elif action == "ecc":
            _print_json(_jsonable(cryptoextra_mod.ecc_small_subgroup_lab(args.secret)))
        else:
            groups = [[float(x) for x in group.split(",") if x.strip()]
                      for group in args.samples.split("|")]
            _print_json(cryptoextra_mod.analyze_timing(
                groups if len(groups) > 1 else groups[0]))
        return 0
    if cmd == "cloud-audit":
        files = {path: Path(path).read_text(encoding="utf-8", errors="replace")
                 for path in args.paths}
        _print_json(cloud_mod.audit_files(files))
        return 0
    if cmd == "ipa":
        result = ipa_mod.analyze_ipa_file(args.path)
        if args.report:
            Path(args.report).write_text(
                ipa_mod.report_markdown(result, redact=args.redact),
                encoding="utf-8")
            print(f"Report written to {args.report}")
        if args.json:
            _print_json(_jsonable(result))
        elif not args.report:
            print(ipa_mod.report_markdown(result, redact=args.redact))
        return 0
    store = _store(args)
    try:
        if cmd == "report":
            findings = None
            if args.findings:
                findings = json.loads(Path(args.findings).read_text(encoding="utf-8"))
            html = report_mod.build_report(
                store, challenge_id=args.challenge_id, title=args.title,
                findings=findings, redact=not args.no_redact)
            Path(args.out).write_text(html, encoding="utf-8")
            print(f"Professional report written to {args.out} "
                  "(open in a browser and print to PDF).")
        elif cmd == "search":
            _print_json({"results": search_mod.global_search(
                store, args.query, limit=args.limit)})
        elif cmd == "backup":
            if action == "export":
                Path(args.out).write_bytes(search_mod.export_backup(
                    store, args.passphrase))
                print(f"Encrypted backup written to {args.out}")
            elif action == "import":
                _print_json(search_mod.import_backup(
                    store, Path(args.path).read_bytes(), args.passphrase,
                    replace=args.replace))
            elif action == "metadata":
                _print_json(search_mod.backup_metadata(Path(args.path).read_bytes()))
            else:
                _print_json({"shortcuts": search_mod.keyboard_shortcuts()})
        return 0
    finally:
        store.close()
