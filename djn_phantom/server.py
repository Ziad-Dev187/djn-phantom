"""Local web interface for Djn Phantom.

Security model:
- Binds to 127.0.0.1 only by default; Host header must be local.
- Random per-run session token; HttpOnly, SameSite=Strict cookie.
- State-changing requests require a CSRF header matching the page token
  (or the session token header for API clients).
- Uploads are analysed in memory and never written to disk.
- Command execution only through the safe runner gate: allowlisted tools,
  explicit confirmation in the interface, no shell, timeout, output cap.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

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
from .apk import analyze_apk_bytes, report_markdown
from .crypto_lab import (decode_chain, hash_id, jwt_decode, parse_bytes_input,
                         rsa_decrypt, xor_bruteforce)
from .db import Store
from .integrity import verify_manifest
from .oob import OOBListener, payloads as oob_payloads
from .playbooks import get_playbook, list_playbooks
from .target import (WEB_CHECKLISTS, detect_tools, ffuf_commands,
                     playbooks_for_ports, recon_commands, reverse_shells,
                     validate_target)
from .triage import triage_bytes
from .writeup import generate_writeup

MAX_BODY = 64 * 1024 * 1024


def _host_allowed(host: str) -> bool:
    """Local Host header check (DNS-rebinding guard).

    urlparse handles the bracketed IPv6 form ([::1]:8765) that a
    plain split on ":" mangles.
    """
    try:
        hostname = urlparse("//" + (host or "").strip()).hostname
    except ValueError:
        return False
    return (hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


def _token_matches(provided: str | None, expected: str) -> bool:
    """Constant-time token comparison for every credential path.

    Header, cookie, CSRF and query-string tokens all go through here
    so no path falls back to a plain equality check. Values are
    compared as UTF-8 bytes because compare_digest rejects non-ASCII
    text.
    """
    if not provided or not expected:
        return False
    return secrets.compare_digest(str(provided).encode("utf-8"),
                                  str(expected).encode("utf-8"))


def _safe_filename(name: str) -> str:
    name = Path(name or "upload.bin").name
    return re.sub(r"[^A-Za-z0-9._\- ]", "_", name)[:120] or "upload.bin"


class PhantomServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store: Store):
        self.store = store
        self.oob_listener = None
        self.team_server = None
        self.session_token = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)
        super().__init__(address, _Handler)


def create_server(store: Store, host: str = "127.0.0.1", port: int = 8765) -> PhantomServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Djn Phantom binds to a local address only.")
    return PhantomServer((host, port), store)


class _Handler(BaseHTTPRequestHandler):
    server: PhantomServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the console clean
        pass

    def _send(self, code: int, body: bytes, content_type: str, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self'; "
                         "script-src 'self'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict):
        self._send(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _error(self, code: int, message: str):
        self._json(code, {"error": message})

    def _send_static(self, name: str):
        # Fixed allowlist of front-end assets; no directory traversal,
        # and nothing here contains a secret (the CSRF token stays in
        # the authenticated page), so assets load before sign-in for
        # the login page stylesheet.
        content_types = {"app.js": "text/javascript; charset=utf-8",
                         "app.css": "text/css; charset=utf-8",
                         "login.css": "text/css; charset=utf-8"}
        if name not in content_types:
            return self._error(404, "Not found.")
        body = (Path(__file__).resolve().parent / "static" / name) \
            .read_bytes()
        return self._send(200, body, content_types[name])

    def _host_ok(self) -> bool:
        return _host_allowed(self.headers.get("Host") or "")

    def _authenticated(self) -> bool:
        if _token_matches(self.headers.get("X-Phantom-Token"),
                          self.server.session_token):
            return True
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "phantom_session" and _token_matches(
                    value, self.server.session_token):
                return True
        return False

    def _csrf_ok(self) -> bool:
        if _token_matches(self.headers.get("X-Phantom-Token"),
                          self.server.session_token):
            return True
        return _token_matches(self.headers.get("X-Phantom-CSRF"),
                              self.server.csrf_token)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0:
            # rfile.read(-1) would block until the client goes away.
            raise ValueError("Invalid Content-Length.")
        if length > MAX_BODY:
            raise ValueError("Request body exceeds the 64 MB limit.")
        return self.rfile.read(length) if length else b""

    def _read_json(self) -> dict:
        body = self._read_body()
        if not body:
            return {}
        try:
            data = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self):
        try:
            self._route_get()
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception:  # pragma: no cover
            # Detail goes to the operator's console, not the client.
            traceback.print_exc()
            self._error(500, "Internal error.")

    def do_POST(self):
        try:
            self._route_post()
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception:  # pragma: no cover
            # Detail goes to the operator's console, not the client.
            traceback.print_exc()
            self._error(500, "Internal error.")

    def _route_get(self):
        if not self._host_ok():
            return self._error(403, "Forbidden host.")
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path.startswith("/static/"):
            return self._send_static(path[len("/static/"):])
        if path == "/" and _token_matches(query.get("token", [""])[0],
                                          self.server.session_token):
            cookie = (f"phantom_session={self.server.session_token}; HttpOnly; "
                      "SameSite=Strict; Path=/")
            return self._send(302, b"", "text/plain",
                              {"Location": "/", "Set-Cookie": cookie})
        if not self._authenticated():
            return self._send(401, _LOGIN_PAGE.encode("utf-8"),
                              "text/html; charset=utf-8")
        store = self.server.store
        if path == "/":
            html = _INDEX_HTML.replace("__CSRF__", self.server.csrf_token) \
                              .replace("__VERSION__", __version__) \
                              .replace("__V030_SECTIONS__", _V030_SECTIONS)
            return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/api/stats":
            return self._json(200, {"stats": store.stats(),
                                    "vault": store.vault.status(),
                                    "integrity": verify_manifest()})
        if path == "/api/challenges":
            return self._json(200, {"challenges": store.list_challenges()})
        match = re.fullmatch(r"/api/challenges/(\d+)", path)
        if match:
            cid = int(match.group(1))
            challenge = store.require_challenge(cid)
            return self._json(200, {"challenge": challenge,
                                    "notes": store.list_notes(cid),
                                    "timeline": store.list_timeline(cid),
                                    "flags": store.list_flags(cid),
                                    "loot": store.list_loot(cid)})
        match = re.fullmatch(r"/api/challenges/(\d+)/writeup", path)
        if match:
            cid = int(match.group(1))
            redact = query.get("redact", ["0"])[0] == "1"
            text = generate_writeup(store, cid, redact=redact)
            return self._send(200, text.encode("utf-8"),
                              "text/markdown; charset=utf-8",
                              {"Content-Disposition":
                               f'attachment; filename="writeup-{cid}.md"'})
        if path == "/api/tools":
            return self._json(200, {"tools": detect_tools()})
        if path == "/api/web-checklists":
            return self._json(200, {"checklists": WEB_CHECKLISTS})
        if path == "/api/competition":
            return self._json(200, competition_mod.summary(store))
        if path == "/api/ctfd/config":
            return self._json(200, ctfd_mod.config_status(store))
        if path == "/api/ctfd/scoreboard":
            client = ctfd_mod.client_from_store(store)
            return self._json(200, {"scoreboard": client.scoreboard()})
        if path == "/api/crack/jobs":
            return self._json(200, {"jobs": crack_mod.list_jobs(store),
                                    "crackers": crack_mod.detect_crackers()})
        if path == "/api/playbooks":
            return self._json(200, {"playbooks": list_playbooks()})
        match = re.fullmatch(r"/api/playbooks/([a-z_]+)", path)
        if match:
            return self._json(200, get_playbook(
                match.group(1), query.get("target", [""])[0]))
        if path == "/api/sandbox":
            return self._json(200, {"engines": runner_mod.detect_sandbox()})
        if path == "/api/oob/status":
            listener = self.server.oob_listener
            if listener is None:
                return self._json(200, {"running": False, "hits": []})
            return self._json(200, {**listener.status(), "hits": listener.hits,
                                    "payloads": oob_payloads(listener.base_url)})
        match = re.fullmatch(r"/api/challenges/(\d+)/similar", path)
        if match:
            return self._json(200, {"similar": memory_mod.similar(
                store, challenge_id=int(match.group(1)))})
        match = re.fullmatch(r"/api/challenges/(\d+)/pack", path)
        if match:
            pack = packs_mod.export_pack(
                store, int(match.group(1)),
                include_flags=query.get("flags", ["0"])[0] == "1",
                include_loot=query.get("loot", ["0"])[0] == "1")
            return self._send(200, json.dumps(pack, indent=2).encode("utf-8"),
                              "application/json",
                              {"Content-Disposition":
                               f'attachment; filename="challenge-{match.group(1)}.phantom-pack.json"'})
        if path == "/api/mode":
            return self._json(200, {**modes_mod.get_mode(store),
                                    "glossary": modes_mod.GLOSSARY,
                                    "guided_steps": modes_mod.GUIDED_STEPS})
        if path == "/api/training":
            return self._json(200, {"challenges": training_mod.list_challenges(store),
                                    "progress": training_mod.progress(store)})
        if path == "/api/apk-dynamic/tools":
            return self._json(200, {"tools": apkdyn_mod.detect_tools(),
                                    "frida_scripts": list(apkdyn_mod.FRIDA_SCRIPTS)})
        if path == "/api/http/history":
            return self._json(200, {"history": httplab_mod.list_history(store)})
        if path == "/api/hints/config":
            return self._json(200, hints_mod.config_status(store))
        if path == "/api/recipes":
            return self._json(200, {"recipes": recipes_mod.list_recipes(store),
                                    "operations": recipes_mod.list_operations()})
        if path == "/api/team/status":
            server = self.server.team_server
            if server is None:
                return self._json(200, {"running": False})
            return self._json(200, {"running": True,
                                    "address": list(server.server_address),
                                    "warning": server.warning,
                                    **server.state.snapshot()})
        if path == "/api/agents/specialists":
            return self._json(200, {
                "specialists": agents_mod.list_specialists(),
                "configured": hints_mod.config_status(store)["configured"]})
        match = re.fullmatch(r"/api/challenges/(\d+)/attack-graph", path)
        if match:
            graph = graph_mod.build_graph(store, int(match.group(1)))
            if query.get("format", [""])[0] == "svg":
                return self._send(
                    200, graph_mod.render_svg(graph).encode("utf-8"),
                    "image/svg+xml",
                    {"Content-Disposition":
                     f'attachment; filename="attack-graph-{match.group(1)}.svg"'})
            if query.get("format", [""])[0] == "json":
                return self._send(
                    200, json.dumps(graph, indent=2).encode("utf-8"),
                    "application/json",
                    {"Content-Disposition":
                     f'attachment; filename="attack-graph-{match.group(1)}.json"'})
            return self._json(200, {"graph": graph,
                                    "svg": graph_mod.render_svg(graph)})
        if path == "/api/cred-reuse/attempts":
            cid = query.get("challenge_id", [""])[0]
            if not cid.isdigit():
                raise ValueError("challenge_id is required.")
            return self._json(200, {"attempts": credreuse_mod.list_attempts(
                store, int(cid)), "services": list(credreuse_mod.SERVICES),
                "warning": credreuse_mod.LOCKOUT_WARNING})

        if path == "/api/stego/tools":
            return self._json(200, {"tools": stego_mod.detect_stego_tools()})
        if path == "/api/forensics/tools":
            return self._json(200, {"tools": forensics_mod.detect_forensics_tools()})
        if path == "/api/firmware/tools":
            return self._json(200, {"tools": firmware_mod.detect_firmware_tools(),
                                    "uart_jtag_notes": firmware_mod.uart_jtag_notes()})
        if path == "/api/flashcards":
            return self._json(200, {"cards": flashcards_mod.list_cards(store),
                                    "due": flashcards_mod.due_cards(store),
                                    "stats": flashcards_mod.stats(store)})
        if path == "/api/snippets":
            query_text = query.get("q", [""])[0]
            items = (snippets_mod.search_snippets(store, query_text)
                     if query_text else snippets_mod.list_snippets(store))
            return self._json(200, {"snippets": items})
        if path == "/api/ocr/status":
            return self._json(200, ocr_mod.detect_ocr())
        if path == "/api/intel/status":
            return self._json(200, intel_mod.config_status(store))
        if path == "/api/shortcuts":
            return self._json(200, {"shortcuts": search_mod.keyboard_shortcuts()})
        if path == "/api/search":
            return self._json(200, {"results": search_mod.global_search(
                store, query.get("q", [""])[0],
                limit=int(query.get("limit", ["50"])[0]))})
        if path == "/api/report":
            cid = query.get("challenge_id", [""])[0]
            html = report_mod.build_report(
                store, challenge_id=int(cid) if cid.isdigit() else None,
                redact=query.get("redact", ["1"])[0] != "0")
            return self._send(200, html.encode("utf-8"),
                              "text/html; charset=utf-8",
                              {"Content-Disposition":
                               'attachment; filename="phantom-report.html"'})
        if path == "/api/reverse/tools":
            return self._json(200, {"tools": reverse_mod.detect_reverse_tools()})
        if path == "/api/mapping/checklists":
            return self._json(200, {"checklists":
                                    mapping_mod.annotate_checklists(WEB_CHECKLISTS)})
        return self._error(404, "Not found.")

    def _route_post(self):
        if not self._host_ok():
            return self._error(403, "Forbidden host.")
        if not self._authenticated():
            return self._error(401, "Authentication required. Open the URL printed at startup.")
        if not self._csrf_ok():
            return self._error(403, "CSRF check failed.")
        path = urlparse(self.path).path
        store = self.server.store

        if path in ("/api/triage", "/api/apk", "/api/stego", "/api/firmware", "/api/pcap", "/api/reverse", "/api/ipa"):
            filename = _safe_filename(self.headers.get("X-Filename", "upload.bin"))
            data = self._read_body()
            if not data:
                raise ValueError("No file data received.")
            if path == "/api/triage":
                return self._json(200, {"triage": triage_bytes(data, filename)})
            if path == "/api/stego":
                result = stego_mod.analyze_stego_bytes(data, filename)
                svg = ""
                if result.get("format") == "wav" or filename.lower().endswith(".wav"):
                    try:
                        svg = stego_mod.spectrogram_svg(data)
                    except Exception:
                        svg = ""
                return self._json(200, {"stego": result, "spectrogram_svg": svg,
                                        "commands": stego_mod.stego_commands(filename)})
            if path == "/api/pcap":
                result = pcap_mod.analyze_pcap_bytes(data, filename)
                return self._json(200, {"pcap": result, "summary_markdown":
                                        pcap_mod.summary_markdown(result)})
            if path == "/api/reverse":
                result = reverse_mod.analyze_binary_bytes(data, filename)
                return self._json(200, {"binary": result,
                                        "tools": reverse_mod.detect_reverse_tools(),
                                        "templates": reverse_mod.tool_templates(filename)})
            if path == "/api/ipa":
                result = ipa_mod.analyze_ipa_bytes(data, filename)
                return self._json(200, {"ipa": result, "report_markdown":
                                        ipa_mod.report_markdown(result)})
            if path == "/api/firmware":
                return self._json(200, {"firmware":
                                        firmware_mod.analyze_firmware(data, filename)})
            analysis = analyze_apk_bytes(data, filename)
            return self._json(200, {"apk": analysis,
                                    "report_markdown": report_markdown(analysis)})

        data = self._read_json()
        if path == "/api/challenges":
            cid = store.add_challenge(
                name=data.get("name", ""), category=data.get("category", "misc"),
                points=int(data.get("points") or 0),
                flag_format=data.get("flag_format", ""),
                status=data.get("status", "not_started"),
                target=data.get("target", ""))
            return self._json(201, {"id": cid, "challenge": store.get_challenge(cid)})
        match = re.fullmatch(r"/api/challenges/(\d+)/(notes|status|flags|loot)", path)
        if match:
            cid, action = int(match.group(1)), match.group(2)
            if action == "notes":
                nid = store.add_note(cid, data.get("body", ""))
                return self._json(201, {"id": nid})
            if action == "status":
                return self._json(200, {"challenge": store.update_status(
                    cid, data.get("status", ""))})
            if action == "flags":
                return self._json(201, store.add_flag_attempt(cid, data.get("flag", "")))
            lid = store.add_loot(cid, data.get("kind", "other"), data.get("value", ""),
                                 label=data.get("label", ""), source=data.get("source", ""))
            return self._json(201, {"id": lid})
        if path == "/api/decode":
            return self._json(200, decode_chain(data.get("text", "")))
        if path == "/api/hash-id":
            return self._json(200, hash_id(data.get("hash", "")))
        if path == "/api/xor":
            raw = parse_bytes_input(data.get("data", ""), data.get("encoding", "auto"))
            return self._json(200, {"results": xor_bruteforce(raw, top=10)})
        if path == "/api/jwt":
            return self._json(200, jwt_decode(data.get("token", "")))
        if path == "/api/rsa":
            def _int_or_none(key):
                value = data.get(key)
                return int(value) if value not in (None, "") else None
            result = rsa_decrypt(int(data["n"]), int(data["e"]), int(data["c"]),
                                 p=_int_or_none("p"), q=_int_or_none("q"),
                                 d=_int_or_none("d"))
            result = {k: (str(v) if isinstance(v, int) and v > 10**18 else v)
                      for k, v in result.items()}
            return self._json(200, result)
        if path == "/api/target":
            target = validate_target(data.get("target", ""))
            ports = [int(p) for p in data.get("ports", []) if str(p).strip()]
            return self._json(200, {"target": target,
                                    "recon": recon_commands(target),
                                    "playbooks": playbooks_for_ports(ports, target)})
        if path == "/api/ffuf":
            return self._json(200, {"commands": ffuf_commands(
                data.get("url", ""),
                wordlist=data.get("wordlist") or
                "/usr/share/seclists/Discovery/Web-Content/common.txt")})
        if path == "/api/reverse-shells":
            return self._json(200, {"shells": reverse_shells(
                data.get("lhost", ""), int(data.get("lport") or 4444))})
        if path == "/api/competition":
            return self._json(200, competition_mod.set_competition(
                store, data.get("name", ""), data.get("ends_at", "")))
        if path == "/api/ctfd/config":
            return self._json(200, ctfd_mod.configure(
                store, data.get("base_url", ""), data.get("token", "")))
        if path == "/api/ctfd/import":
            client = ctfd_mod.client_from_store(store)
            return self._json(200, ctfd_mod.import_challenges(
                store, client, fetch_details=bool(data.get("details"))))
        match = re.fullmatch(r"/api/challenges/(\d+)/ctfd-submit", path)
        if match:
            client = ctfd_mod.client_from_store(store)
            return self._json(200, ctfd_mod.submit_and_record(
                store, client, int(match.group(1)), data.get("flag", "")))
        if path == "/api/packs/import":
            cid = packs_mod.import_pack(store, data.get("pack") or {},
                                        passphrase=data.get("passphrase", ""))
            return self._json(201, {"id": cid})
        match = re.fullmatch(r"/api/challenges/(\d+)/pack-encrypted", path)
        if match:
            pack = packs_mod.export_pack(
                store, int(match.group(1)),
                include_flags=bool(data.get("flags")),
                include_loot=bool(data.get("loot")),
                passphrase=data.get("passphrase", ""))
            return self._json(200, {"pack": pack})
        if path == "/api/terminal/run":
            argv = runner_mod.parse_command(data.get("command", ""))
            cid = data.get("challenge_id")
            return self._json(200, runner_mod.run_allowlisted(
                argv, confirm=bool(data.get("confirm")),
                timeout=int(data.get("timeout") or 120),
                store=store, challenge_id=int(cid) if cid else None))
        if path == "/api/sandbox/command":
            return self._json(200, runner_mod.build_sandbox_command(
                data.get("path", ""), data.get("args") or [],
                confirm=bool(data.get("confirm")),
                confirm_root=bool(data.get("confirm_root"))))
        if path == "/api/sandbox/run":
            return self._json(200, runner_mod.run_sandboxed(
                data.get("path", ""), data.get("args") or [],
                confirm=bool(data.get("confirm")),
                confirm_root=bool(data.get("confirm_root")),
                timeout=int(data.get("timeout") or 60)))
        if path in ("/api/hex/dump", "/api/hex/edit", "/api/hex/diff",
                    "/api/hex/entropy"):
            def _b64(key):
                return base64.b64decode(data.get(key, ""))
            if path == "/api/hex/dump":
                return self._json(200, hexlab.hexdump(
                    _b64("data"), int(data.get("offset") or 0),
                    int(data.get("length") or 4096)))
            if path == "/api/hex/edit":
                return self._json(200, hexlab.apply_edits(
                    _b64("data"), data.get("edits") or []))
            if path == "/api/hex/diff":
                return self._json(200, hexlab.binary_diff(_b64("a"), _b64("b")))
            return self._json(200, hexlab.entropy_profile(_b64("data")))
        if path == "/api/crack/jobs":
            cid = data.get("challenge_id")
            job_id = crack_mod.create_job(
                store, data.get("hash", ""), tool=data.get("tool", "john"),
                hash_format=data.get("format", ""),
                wordlist=data.get("wordlist") or crack_mod.DEFAULT_WORDLIST,
                challenge_id=int(cid) if cid else None)
            return self._json(201, {"job": crack_mod.get_job(store, job_id)})
        match = re.fullmatch(r"/api/crack/jobs/(\d+)/run", path)
        if match:
            return self._json(200, {"job": crack_mod.run_job(
                store, int(match.group(1)), confirm=bool(data.get("confirm")),
                timeout=int(data.get("timeout") or 300))})
        if path == "/api/similar":
            cid = data.get("challenge_id")
            return self._json(200, {"similar": memory_mod.similar(
                store, challenge_id=int(cid) if cid else None,
                query=data.get("query", ""), sha256=data.get("sha256", ""))})
        if path == "/api/oob/start":
            if self.server.oob_listener is not None:
                self.server.oob_listener.stop()
            listener = OOBListener(
                store=store, host=data.get("host") or "127.0.0.1",
                port=int(data.get("port") or 0),
                allow_remote=bool(data.get("allow_remote")))
            self.server.oob_listener = listener
            return self._json(200, {**listener.start(),
                                    "payloads": oob_payloads(listener.base_url)})
        if path == "/api/oob/stop":
            if self.server.oob_listener is not None:
                self.server.oob_listener.stop()
                self.server.oob_listener = None
            return self._json(200, {"running": False})
        if path == "/api/mode":
            return self._json(200, modes_mod.set_mode(store, data.get("mode", "")))
        if path == "/api/team/start":
            if self.server.team_server is not None:
                self.server.team_server.shutdown()
            server = team_mod.start_team_server(
                data.get("passphrase", ""), host=data.get("host") or "127.0.0.1",
                port=int(data.get("port") or 0),
                allow_remote=bool(data.get("allow_remote")))
            self.server.team_server = server
            return self._json(200, {"running": True,
                                    "address": list(server.server_address),
                                    "warning": server.warning})
        if path == "/api/team/stop":
            if self.server.team_server is not None:
                self.server.team_server.shutdown()
                self.server.team_server = None
            return self._json(200, {"running": False})
        if path == "/api/team/sync":
            locks = {}
            if data.get("lock_challenge"):
                locks[data["lock_challenge"]] = data.get("lock_action", "acquire")
            payload = {**team_mod.export_state(store), "locks": locks}
            merged = team_mod.sync_with_server(
                data.get("base_url", ""), data.get("passphrase", ""),
                data.get("member", ""), payload)
            applied = team_mod.apply_state(store, merged)
            return self._json(200, {"merged": merged, "applied": applied})
        if path == "/api/training/submit":
            return self._json(200, training_mod.submit(
                store, data.get("key", ""), data.get("flag", "")))
        if path == "/api/apk-dynamic/templates":
            return self._json(200, {
                "commands": apkdyn_mod.command_templates(
                    data.get("apk_path", "app.apk"),
                    data.get("package", "com.example.app")),
                "repack": apkdyn_mod.repack_plan(data.get("apk_path", "app.apk")),
                "frida_scripts": apkdyn_mod.FRIDA_SCRIPTS,
                "network_config": apkdyn_mod.network_security_config()})
        if path == "/api/apk-dynamic/patch-manifest":
            return self._json(200, {"patched": apkdyn_mod.patch_manifest_text(
                data.get("manifest", ""),
                debuggable=bool(data.get("debuggable", True)),
                cleartext=bool(data.get("cleartext")))})
        if path == "/api/http/send":
            cid = data.get("challenge_id")
            return self._json(200, httplab_mod.send_request(
                data.get("method", "GET"), data.get("url", ""),
                headers=data.get("headers") or {}, body=data.get("body", ""),
                confirm=bool(data.get("confirm")),
                timeout=int(data.get("timeout") or 15),
                allow_metadata=bool(data.get("allow_metadata")),
                store=store, challenge_id=int(cid) if cid else None))
        if path == "/api/http/compare":
            history = {h["id"]: h for h in httplab_mod.list_history(store, 200)}
            first = history.get(int(data.get("first", 0)))
            second = history.get(int(data.get("second", 0)))
            if not first or not second:
                raise ValueError("Both history ids must exist.")
            return self._json(200, httplab_mod.compare_responses(first, second))
        if path == "/api/http/har":
            return self._json(200, {"requests": httplab_mod.import_har(
                data.get("har", ""))})
        if path == "/api/osint":
            kind = data.get("kind", "dorks")
            target = data.get("target", "")
            if kind == "dorks":
                return self._json(200, {"results": osint_mod.google_dorks(target)})
            if kind == "username":
                return self._json(200, {"results": osint_mod.username_links(target)})
            if kind == "links":
                return self._json(200, {"results": osint_mod.reference_links(target)})
            if kind == "dns":
                return self._json(200, osint_mod.dns_lookup(target))
            raise ValueError(f"Unknown OSINT lookup: {kind}")
        if path == "/api/osint/exif":
            raw = base64.b64decode(data.get("data", ""))
            return self._json(200, osint_mod.exif_gps(raw))
        if path == "/api/hints/config":
            return self._json(200, hints_mod.configure(
                store, data.get("api_key", ""), data.get("endpoint", ""),
                data.get("model", "")))
        if path == "/api/hints":
            return self._json(200, hints_mod.get_hint(
                store, category=data.get("category", "misc"),
                level=int(data.get("level") or 1),
                context=data.get("context", ""),
                include_context=bool(data.get("include_context"))))
        if path == "/api/plugins/verify":
            return self._json(200, plugins_mod.verify_plugin(
                data.get("path", ""), hmac_key=data.get("hmac_key", "")))
        if path == "/api/plugins/run":
            if not data.get("confirm"):
                raise ValueError("Running a plugin requires explicit confirmation.")
            return self._json(200, plugins_mod.run_plugin(
                data.get("path", ""), data.get("payload") or {},
                hmac_key=data.get("hmac_key", ""),
                timeout=int(data.get("timeout") or 15)))
        if path == "/api/netmap":
            network = netmap_mod.parse_nmap_xml(data.get("xml", ""))
            return self._json(200, {"network": network,
                                    "svg": netmap_mod.render_svg(network)})
        if path == "/api/recipes/run":
            return self._json(200, recipes_mod.run_recipe(
                data.get("steps") or [], data.get("input", "")))
        if path == "/api/recipes/save":
            return self._json(200, recipes_mod.save_recipe(
                store, data.get("name", ""), data.get("steps") or []))
        if path == "/api/recipes/export":
            return self._json(200, recipes_mod.export_recipe(
                store, data.get("name", "")))
        if path == "/api/recipes/import":
            return self._json(200, recipes_mod.import_recipe(
                store, data.get("recipe") or {}))
        if path == "/api/agents/run":
            cid = data.get("challenge_id")
            return self._json(200, agents_mod.run_panel(
                store, challenge_id=int(cid) if cid else None,
                context=data.get("context", ""),
                specialists=data.get("specialists") or None,
                consent=bool(data.get("consent"))))
        if path == "/api/attack-graph":
            cid = data.get("challenge_id")
            if not cid:
                raise ValueError("challenge_id is required.")
            network = None
            if data.get("xml"):
                network = netmap_mod.parse_nmap_xml(data["xml"])
            graph = graph_mod.build_graph(store, int(cid), network=network)
            return self._json(200, {"graph": graph,
                                    "svg": graph_mod.render_svg(graph)})
        if path == "/api/cred-reuse/plan":
            cid = data.get("challenge_id")
            if not cid:
                raise ValueError("challenge_id is required.")
            plan = credreuse_mod.build_plan(
                store, int(cid), services=data.get("services") or None,
                max_attempts=int(data.get("max_attempts") or 20),
                delay_seconds=float(data.get("delay_seconds") or 2.0))
            for attempt in plan["attempts"]:
                attempt.pop("command", None)  # masked display only
            return self._json(200, {"plan": plan})
        if path == "/api/cred-reuse/run":
            cid = data.get("challenge_id")
            if not cid:
                raise ValueError("challenge_id is required.")
            return self._json(200, credreuse_mod.run_plan(
                store, int(cid), services=data.get("services") or None,
                confirm=bool(data.get("confirm")),
                max_attempts=int(data.get("max_attempts") or 20),
                delay_seconds=float(data.get("delay_seconds") or 2.0)))
        if path == "/api/cred-reuse/generate":
            return self._json(200, {
                "usernames": credreuse_mod.generate_usernames(
                    data.get("names") or []),
                "password_mutations": credreuse_mod.mutate_words(
                    data.get("words") or [])})
        if path == "/api/apk-deep/plan":
            return self._json(200, {
                "emulator": apkdeep_mod.emulator_plan(
                    avd=data.get("avd", ""),
                    apk_path=data.get("apk_path", "app.apk"),
                    package=data.get("package", "com.example.app"),
                    serial=data.get("serial", "")),
                "data": apkdeep_mod.data_extraction_plan(
                    package=data.get("package", "com.example.app"),
                    serial=data.get("serial", "")),
                "memory": apkdeep_mod.frida_memory_plan(
                    package=data.get("package", "com.example.app"))})
        if path == "/api/apk-deep/parse":
            kind = data.get("kind", "")
            text = data.get("text", "")
            if kind == "devices":
                return self._json(200, {"devices":
                                        apkdeep_mod.parse_adb_devices(text)})
            if kind == "ui":
                return self._json(200, apkdeep_mod.parse_ui_dump(text))
            if kind == "logcat":
                return self._json(200, apkdeep_mod.analyse_logcat(
                    text, package=data.get("package", "")))
            if kind == "memory":
                return self._json(200, apkdeep_mod.analyse_memory_strings(text))
            raise ValueError(f"Unknown parse kind: {kind}")
        if path == "/api/apk-deep/run":
            cid = data.get("challenge_id")
            return self._json(200, apkdeep_mod.execute_step(
                data.get("argv") or [], confirm=bool(data.get("confirm")),
                timeout=int(data.get("timeout") or 60), store=store,
                challenge_id=int(cid) if cid else None))
        if path == "/api/forensics/commands":
            return self._json(200, {
                "volatility": forensics_mod.volatility_commands(data.get("image", "memory.raw")),
                "yara": forensics_mod.yara_commands(data.get("rules", "rules.yar"),
                                                    data.get("target", "sample.bin")),
                "capa": forensics_mod.capa_commands(data.get("target", "sample.bin")),
                "floss": forensics_mod.floss_commands(data.get("target", "sample.bin"))})
        if path == "/api/forensics/parse":
            kind, text = data.get("kind", ""), data.get("text", "")
            parsers = {"volatility": forensics_mod.parse_volatility_output,
                       "yara": forensics_mod.parse_yara_output,
                       "capa": forensics_mod.parse_capa_output,
                       "floss": forensics_mod.parse_floss_output}
            if kind not in parsers:
                raise ValueError(f"Unknown parse kind: {kind}")
            return self._json(200, parsers[kind](text))
        if path == "/api/forensics/iocs":
            return self._json(200, forensics_mod.extract_iocs(data.get("text", "")))
        if path == "/api/forensics/timeline":
            sources = data.get("sources") or []
            timeline = forensics_mod.build_timeline(sources)
            return self._json(200, {**timeline, "markdown":
                                    forensics_mod.timeline_markdown(timeline["events"])})
        if path == "/api/firmware/qemu":
            return self._json(200, firmware_mod.qemu_plan(data.get("arch", "")))
        if path == "/api/crypto-adv":
            action = data.get("action", "")
            if action == "wiener":
                return self._json(200, cryptoadv_mod.rsa_wiener(
                    int(data["n"]), int(data["e"]),
                    c=int(data["c"]) if data.get("c") else None))
            if action == "hastad":
                pairs = [(int(n), int(c)) for n, c in data.get("pairs") or []]
                return self._json(200, cryptoadv_mod.rsa_hastad(
                    pairs, int(data.get("e") or 3)))
            if action == "common-factor":
                moduli = [int(x) for x in data.get("moduli") or []]
                return self._json(200, {"results":
                                        cryptoadv_mod.rsa_common_factor(moduli)})
            if action == "franklin-reiter":
                return self._json(200, cryptoadv_mod.rsa_franklin_reiter(
                    int(data["n"]), int(data.get("e") or 3), int(data["c1"]),
                    int(data["c2"]), int(data.get("a") or 1), int(data["b"])))
            if action == "padding-oracle":
                oracle = cryptoadv_mod.make_lab_oracle(
                    data.get("plaintext") or "phantom{padding_oracle_lab}")
                result = cryptoadv_mod.padding_oracle_attack(
                    oracle, oracle.iv, oracle.ciphertext)
                return self._json(200, {"laboratory": oracle.info(),
                                        "attack": result})
            if action == "ecb-lab":
                return self._json(200, cryptoadv_mod.ecb_forge_admin_result(
                    cryptoadv_mod.EcbLab(), data.get("email") or "user@example.com"))
            if action == "cbc-lab":
                return self._json(200, cryptoadv_mod.cbc_bitflip_admin_result(
                    cryptoadv_mod.CbcLab()))
            if action == "length-extension":
                secret_range = data.get("secret_range")
                if isinstance(secret_range, list) and len(secret_range) == 2:
                    secret_range = tuple(secret_range)
                return self._json(200, cryptoadv_mod.length_extension(
                    data.get("algo", "md5"), data.get("hash", ""),
                    int(data.get("original_len") or 0), data.get("append", ""),
                    secret_len=data.get("secret_len"),
                    secret_len_range=secret_range))
            raise ValueError(f"Unknown advanced crypto action: {action}")
        if path == "/api/mapping/finding":
            entries = mapping_mod.map_finding(data.get("text", ""))
            return self._json(200, {"entries": entries, "markdown":
                                    mapping_mod.mapping_markdown(entries)})
        if path == "/api/mapping/checklist":
            return self._json(200, mapping_mod.map_checklist(data.get("key", "")))
        if path == "/api/mapping/playbook":
            return self._json(200, mapping_mod.map_playbook(data.get("key", "")))
        if path == "/api/flashcards/add":
            cid = flashcards_mod.add_card(store, data.get("front", ""),
                                          data.get("back", ""),
                                          tags=data.get("tags", ""))
            return self._json(201, {"id": cid,
                                    "card": flashcards_mod.get_card(store, cid)})
        if path == "/api/flashcards/review":
            return self._json(200, flashcards_mod.review_card(
                store, int(data["id"]), int(data["grade"])))
        if path == "/api/flashcards/generate":
            if data.get("challenge_id"):
                return self._json(200, flashcards_mod.generate_from_notes(
                    store, int(data["challenge_id"])))
            return self._json(200, flashcards_mod.generate_from_techniques(store))
        if path == "/api/snippets/add":
            sid = snippets_mod.add_snippet(
                store, data.get("name", ""), data.get("body", ""),
                language=data.get("language", "shell"),
                tags=data.get("tags", ""),
                description=data.get("description", ""))
            return self._json(201, {"id": sid,
                                    "snippet": snippets_mod.require_snippet(store, sid)})
        if path == "/api/snippets/seed":
            return self._json(200, snippets_mod.seed_snippets(store))
        if path == "/api/snippets/render":
            return self._json(200, snippets_mod.render_snippet(
                snippets_mod.require_snippet(store, data.get("name", "")),
                data.get("variables") or {}))
        if path == "/api/snippets/run":
            return self._json(200, snippets_mod.run_snippet(
                store, data.get("name", ""), data.get("variables") or {},
                confirm=bool(data.get("confirm"))))
        if path == "/api/snippets/delete":
            return self._json(200, {"deleted":
                                    snippets_mod.delete_snippet(store, data.get("name", ""))})
        if path == "/api/ocr":
            raw = base64.b64decode(data.get("data") or "", validate=False)
            if not raw:
                raise ValueError("No image data received.")
            return self._json(200, ocr_mod.ocr_image_bytes(
                raw, data.get("filename", "image.png"),
                confirm=bool(data.get("confirm")),
                language=data.get("language", "eng")))
        if path == "/api/intel/config":
            return self._json(200, intel_mod.configure(
                store, data.get("provider", ""), data.get("api_key", ""),
                api_id=data.get("api_id", "")))
        if path == "/api/intel/shodan-host":
            return self._json(200, intel_mod.shodan_host(
                store, data.get("ip", ""), confirm=bool(data.get("confirm"))))
        if path == "/api/intel/shodan-search":
            return self._json(200, intel_mod.shodan_search(
                store, data.get("query", ""), confirm=bool(data.get("confirm"))))
        if path == "/api/intel/censys-host":
            return self._json(200, intel_mod.censys_host(
                store, data.get("ip", ""), confirm=bool(data.get("confirm"))))
        if path == "/api/pwn":
            action = data.get("action", "")
            if action == "cyclic":
                pattern = pwn_mod.cyclic(int(data.get("length") or 100),
                                         n=int(data.get("n") or 4))
                return self._json(200, {"pattern": pattern.decode("latin-1"),
                                        "length": len(pattern)})
            if action == "cyclic-find":
                value = data.get("value", "")
                if isinstance(value, str) and value.lower().startswith("0x"):
                    value = int(value, 16)
                return self._json(200, {"offset": pwn_mod.cyclic_find(
                    value, n=int(data.get("n") or 4))})
            if action == "rop":
                raw = bytes.fromhex(data.get("hex", ""))
                return self._json(200, {"gadgets": pwn_mod.find_rop_gadgets(
                    raw, arch=data.get("arch", "x86_64"),
                    base=int(str(data.get("base") or "0"), 0))})
            if action == "xor-shellcode":
                result = pwn_mod.xor_encode_shellcode(
                    bytes.fromhex(data.get("hex", "")),
                    bytes.fromhex(data.get("badchars") or "00"))
                result.pop("encoded", None)
                return self._json(200, result)
            if action == "format-string":
                result = pwn_mod.format_string_helper(
                    int(data.get("offset") or 6), arch=data.get("arch", "x86_64"))
                result.pop("payload", None)
                return self._json(200, result)
            if action == "libc":
                return self._json(200, pwn_mod.libc_leak_calc(
                    int(str(data.get("leak") or "0"), 0), data.get("symbol", "puts")))
            raise ValueError(f"Unknown pwn action: {action}")
        if path == "/api/crawler":
            auth = data.get("auth_headers") or None
            return self._json(200, crawler_mod.crawl(
                data.get("url", ""), confirm=bool(data.get("confirm")),
                max_depth=int(data.get("depth") or 2),
                max_pages=int(data.get("pages") or 30), auth_headers=auth))
        if path == "/api/crawler/openapi":
            return self._json(200, crawler_mod.analyze_openapi(data.get("document", "")))
        if path == "/api/crawler/graphql":
            if data.get("document"):
                return self._json(200, crawler_mod.analyze_graphql_introspection(
                    data["document"]))
            return self._json(200, {"query": crawler_mod.graphql_introspection_query()})
        if path == "/api/password":
            action = data.get("action", "analyze")
            words = [w.strip() for w in str(data.get("words", "")).split(",") if w.strip()]
            if action == "analyze":
                return self._json(200, password_mod.analyze_password(data.get("password", "")))
            if action == "mutate":
                return self._json(200, {"candidates": password_mod.mutate_passwords(
                    words, limit=int(data.get("limit") or 200))})
            if action == "rules":
                return self._json(200, {"rules": password_mod.hashcat_rules()})
            if action == "usernames":
                return self._json(200, {"usernames": password_mod.usernames_from_names(words)})
            if action == "markov":
                return self._json(200, {"candidates": password_mod.markov_generate(
                    words, count=int(data.get("count") or 20),
                    seed=int(data.get("seed") or 1))})
            raise ValueError(f"Unknown password action: {action}")
        if path == "/api/crypto-extra":
            action = data.get("action", "")
            if action == "mt":
                outputs = [int(x, 0) for x in str(data.get("outputs", "")).replace(",", " ").split()]
                return self._json(200, {"next_outputs": cryptoextra_mod.clone_from_outputs(
                    outputs, count=int(data.get("count") or 10))})
            if action == "lcg":
                states = [int(x.strip(), 0) for x in str(data.get("states", "")).split(",") if x.strip()]
                modulus = data.get("modulus")
                return self._json(200, cryptoextra_mod.crack_lcg(
                    states, modulus=int(modulus) if modulus else None))
            if action == "ecc":
                return self._json(200, cryptoextra_mod.ecc_small_subgroup_lab(
                    int(data.get("secret") or 12345)))
            if action == "timing":
                groups = [[float(x) for x in group.split(",") if x.strip()]
                          for group in str(data.get("samples", "")).split("|")]
                return self._json(200, cryptoextra_mod.analyze_timing(
                    groups if len(groups) > 1 else groups[0]))
            raise ValueError(f"Unknown crypto-extra action: {action}")
        if path == "/api/cloud-audit":
            files = data.get("files") or {data.get("filename") or "input.txt":
                                          data.get("text", "")}
            return self._json(200, cloud_mod.audit_files(files))
        if path == "/api/search":
            return self._json(200, {"results": search_mod.global_search(
                store, data.get("query", ""), limit=int(data.get("limit") or 50))})
        if path == "/api/report":
            cid = data.get("challenge_id")
            html = report_mod.build_report(
                store, challenge_id=int(cid) if cid else None,
                title=data.get("title") or "Djn Phantom Security Report",
                findings=data.get("findings"), redact=data.get("redact", True))
            return self._json(200, {"html": html})
        if path == "/api/backup/export":
            raw = search_mod.export_backup(store, data.get("passphrase", ""))
            return self._json(200, {"backup_base64": base64.b64encode(raw).decode(),
                                    "size": len(raw)})
        if path == "/api/backup/import":
            raw = base64.b64decode(data.get("data") or "", validate=False)
            return self._json(200, search_mod.import_backup(
                store, raw, data.get("passphrase", ""),
                replace=bool(data.get("replace"))))
        return self._error(404, "Not found.")


_LOGIN_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Djn Phantom</title><link rel="stylesheet" href="/static/login.css"></head><body><main>
<h1>Djn Phantom</h1><p>This interface requires the session link printed in the
terminal at startup, for example <code>http://127.0.0.1:8765/?token=...</code>.</p>
<p>The token is generated per run and stored in an HttpOnly cookie.</p>
</main></body></html>"""

_V030_SECTIONS = """
<section class="tab" id="tab-team">
  <div class="card"><h2>Team LAN synchronisation</h2>
    <p class="muted">Encrypted, passphrase-authenticated synchronisation of challenge
    status, notes, presence and locks over a trusted local network. The service binds
    to 127.0.0.1 by default; opening it to the network requires explicit opt-in.</p>
    <div class="grid">
      <div><label>Team passphrase (minimum 8 characters)</label>
      <input id="team-pass" type="password"></div>
      <div><label>Your member name</label><input id="team-member" placeholder="operator-1"></div>
      <div><label>Bind host</label><input id="team-host" value="127.0.0.1"></div>
      <div><label>Port (0 = automatic)</label><input id="team-port" type="number" value="0"></div>
      <div><label>Server base URL (for sync)</label>
      <input id="team-url" placeholder="http://127.0.0.1:8899"></div>
    </div>
    <label class="check"><input type="checkbox" id="team-remote">
      Allow binding to a network address. Anyone with the passphrase can then
      read and modify synchronised data.</label>
    <button class="action" data-action="teamStart">Start team service</button>
    <button class="ghost" data-action="teamSync">Synchronise now</button>
    <button class="ghost" data-action="teamStatus">Status</button>
    <button class="ghost" data-action="teamStop">Stop service</button>
    <div id="team-out"></div></div>
</section>

<section class="tab" id="tab-training">
  <div class="card"><h2>Training mode</h2>
    <div class="guide">Graded built-in challenges. Flags are verified by hash;
    XP, badges and the skill tree track progress.</div>
    <button class="action" data-action="loadTraining">Load training</button>
    <div id="training-out"></div></div>
</section>

<section class="tab" id="tab-apkdyn">
  <div class="card"><h2>Dynamic APK lab</h2>
    <p class="muted">Tool detection, Frida and objection templates, and a repack plan.
    Use only on an emulator or a device you own, with an application you are
    authorised to test. Nothing runs without confirmation through the safe gate.</p>
    <div class="grid">
      <div><label>APK path</label><input id="dyn-apk" value="app.apk"></div>
      <div><label>Package name</label><input id="dyn-pkg" value="com.example.app"></div>
    </div>
    <button class="action" data-action="apkDyn">Generate templates and repack plan</button>
    <button class="ghost" data-action="apkDynTools">Detect tools</button>
    <div id="dyn-out"></div></div>
  <div class="card"><h2>Manifest patch</h2>
    <label>Decoded AndroidManifest.xml</label><textarea id="dyn-manifest"></textarea>
    <label class="check"><input type="checkbox" id="dyn-debug" checked> Set debuggable</label>
    <label class="check"><input type="checkbox" id="dyn-clear"> Permit cleartext traffic</label>
    <button class="action" data-action="apkPatch">Patch manifest</button>
    <div id="dyn-patch-out"></div></div>
</section>

<section class="tab" id="tab-httplab">
  <div class="card"><h2>HTTP repeater</h2>
    <p class="muted">Requests are sent only after confirmation, to the target you
    enter for your challenge. Cloud metadata addresses are blocked by default.</p>
    <div class="grid">
      <div><label>Method</label><select id="http-method">
        <option>GET</option><option>POST</option><option>PUT</option>
        <option>PATCH</option><option>DELETE</option><option>HEAD</option>
        <option>OPTIONS</option></select></div>
      <div><label>URL</label><input id="http-url" placeholder="http://10.10.10.3/"></div>
      <div><label>Challenge id (optional)</label><input id="http-ch" type="number"></div>
    </div>
    <label>Headers (JSON object)</label><textarea id="http-headers">{}</textarea>
    <label>Body</label><textarea id="http-body"></textarea>
    <label class="check"><input type="checkbox" id="http-confirm">
      I confirm this request targets a system I am authorised to test.</label>
    <button class="action" data-action="httpSend">Send request</button>
    <button class="ghost" data-action="httpHistory">History</button>
    <div id="http-out"></div></div>
  <div class="card"><h2>Compare responses and import HAR</h2>
    <div class="grid">
      <div><label>First history id</label><input id="http-first" type="number"></div>
      <div><label>Second history id</label><input id="http-second" type="number"></div>
    </div>
    <button class="action" data-action="httpCompare">Compare</button>
    <label>HAR file content</label><textarea id="http-har"></textarea>
    <button class="ghost" data-action="httpHar">Import HAR (nothing is sent)</button>
    <div id="http-cmp-out"></div></div>
</section>

<section class="tab" id="tab-osint">
  <div class="card"><h2>OSINT</h2>
    <p class="muted">Generators produce queries and links for you to open deliberately.
    Nothing is fetched from third-party services automatically; DNS resolution runs
    only when you request it.</p>
    <div class="grid">
      <div><label>Lookup</label><select id="osint-kind">
        <option value="dorks">Google dorks</option>
        <option value="username">Username links</option>
        <option value="links">Domain reference links</option>
        <option value="dns">DNS resolution</option></select></div>
      <div><label>Target</label><input id="osint-target" placeholder="example.org"></div>
    </div>
    <button class="action" data-action="runOsint">Generate</button>
    <label>Photo for EXIF GPS extraction</label><input type="file" id="osint-file" accept="image/jpeg">
    <button class="ghost" data-action="osintExif">Extract EXIF GPS</button>
    <div id="osint-out"></div></div>
</section>

<section class="tab" id="tab-hints">
  <div class="card"><h2>Hint ladder</h2>
    <p class="muted">Graduated hints that do not reveal the flag. Configure an
    OpenAI-compatible provider with your own key (stored encrypted), or use the
    offline rule-based ladder. Challenge context is sent only with explicit consent.</p>
    <div class="grid">
      <div><label>API key</label><input id="ai-key" type="password"></div>
      <div><label>Endpoint</label><input id="ai-endpoint" placeholder="https://api.openai.com/v1"></div>
      <div><label>Model</label><input id="ai-model" placeholder="gpt-4o-mini"></div>
      <div><label>Category</label><select id="hint-cat">
        <option>web</option><option>crypto</option><option>encoding</option>
        <option>forensics</option><option>reverse</option><option>pwn</option>
        <option selected>misc</option></select></div>
      <div><label>Level</label><select id="hint-level">
        <option value="1">1 - direction</option>
        <option value="2">2 - technique</option>
        <option value="3">3 - concrete step</option></select></div>
    </div>
    <label>Challenge context (optional)</label><textarea id="hint-context"></textarea>
    <label class="check"><input type="checkbox" id="hint-consent">
      I consent to sending the context above to the configured AI provider.</label>
    <button class="action" data-action="aiConfig">Save provider configuration</button>
    <button class="ghost" data-action="getHint">Request hint</button>
    <div id="hint-out"></div></div>
</section>

<section class="tab" id="tab-plugins">
  <div class="card"><h2>Signed plugins</h2>
    <p class="muted">Plugins declare permissions, are signature-verified before every
    load, and run isolated with a timeout and output cap. Network and file-write
    permissions are never granted.</p>
    <div class="grid">
      <div><label>Plugin directory</label><input id="pl-path" placeholder="/home/kali/plugins/flag-extractor"></div>
      <div><label>HMAC key</label><input id="pl-key" type="password"></div>
    </div>
    <label>Payload (JSON)</label><textarea id="pl-payload">{"text": "paste output here"}</textarea>
    <label class="check"><input type="checkbox" id="pl-confirm">
      I confirm running this verified plugin.</label>
    <button class="action" data-action="pluginVerify">Verify signature</button>
    <button class="ghost" data-action="pluginRun">Run plugin</button>
    <div id="pl-out"></div></div>
</section>

<section class="tab" id="tab-netmap">
  <div class="card"><h2>Network map</h2>
    <label>nmap XML output (nmap -oX - ...)</label><textarea id="nm-xml"></textarea>
    <button class="action" data-action="runNetmap">Render map</button>
    <div id="nm-out"></div></div>
</section>

<section class="tab" id="tab-recipes">
  <div class="card"><h2>Solver recipes</h2>
    <p class="muted">Add operations from the palette, drag steps to reorder them,
    remove steps, then run with a full trace, save, and share as JSON. The JSON
    view below stays in sync and remains editable.</p>
    <label>Input text</label><textarea id="rc-input"></textarea>
    <label>Operation palette (click to add)</label>
    <div class="op-palette" id="rc-palette"><span class="muted">Loading operations...</span></div>
    <label>Chain (drag to reorder)</label>
    <div class="recipe-chain" id="rc-chain"></div>
    <label>Steps (JSON list, synchronised with the chain)</label>
    <textarea id="rc-steps">[{"op":"base64_decode"},{"op":"extract_flags"}]</textarea>
    <div class="grid">
      <div><label>Recipe name</label><input id="rc-name"></div>
    </div>
    <button class="action" data-action="recipeRun">Run recipe</button>
    <button class="ghost" data-action="recipeSave">Save recipe</button>
    <button class="ghost" data-action="recipeList">List saved recipes</button>
    <button class="ghost" data-action="recipeExport">Export as JSON</button>
    <button class="ghost" data-action="recipeSyncFromJson">Load chain from JSON</button>
    <div id="rc-out"></div></div>
</section>

<section class="tab" id="tab-guide">
  <div class="card"><h2>Guide and glossary</h2>
    <div id="guide-out" class="muted">Loading...</div></div>
</section>
"""

_INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf" content="__CSRF__">
<title>Djn Phantom</title>
<link rel="stylesheet" href="/static/app.css">
</head>
<body>
<header>
  <div><h1>Djn <span>Phantom</span></h1>
  <div class="sub">CTF operations console for Kali Linux. Local only. Execution requires explicit confirmation through the safe gate. Press Ctrl+K for the command palette.</div></div>
  <div><span class="ver">v__VERSION__</span>
  <select id="ui-mode" data-change="setMode" class="mode-select">
    <option value="beginner">Beginner mode</option>
    <option value="pro">Professional mode</option></select></div>
</header>
<nav id="tabs">
  <button data-tab="dashboard" class="active">Dashboard</button>
  <button data-tab="challenges">Challenges</button>
  <button data-tab="triage">File Triage</button>
  <button data-tab="crypto">Crypto Lab</button>
  <button data-tab="target">Target Workspace</button>
  <button data-tab="web">Web Lab</button>
  <button data-tab="apk">APK Autopsy</button>
  <button data-tab="competition">Competition</button>
  <button data-tab="operations">CTFd and Packs</button>
  <button data-tab="terminal">Terminal</button>
  <button data-tab="hex">Hex Lab</button>
  <button data-tab="crack">Hash Cracking</button>
  <button data-tab="playbooks">Playbooks</button>
  <button data-tab="oob">OOB Listener</button>
  <button data-tab="team">Team LAN</button>
  <button data-tab="training">Training</button>
  <button data-tab="apkdyn">APK Dynamic Lab</button>
  <button data-tab="httplab">HTTP Lab</button>
  <button data-tab="osint">OSINT</button>
  <button data-tab="hints">Hint Ladder</button>
  <button data-tab="plugins">Plugins</button>
  <button data-tab="netmap">Network Map</button>
  <button data-tab="recipes">Solver Recipes</button>
  <button data-tab="guide">Guide and Glossary</button>
  <button data-tab="agents">AI Agents</button>
  <button data-tab="graph">Attack Graph</button>
  <button data-tab="credreuse">Credential Reuse</button>
  <button data-tab="apkdeep">APK Deep Lab</button>
  <button data-tab="stego">Stego Lab</button>
  <button data-tab="forensics">Forensics</button>
  <button data-tab="firmware">Firmware Lab</button>
  <button data-tab="cryptoadv">Advanced Crypto</button>
  <button data-tab="mapping">MITRE / CWE</button>
  <button data-tab="flashcards">Flashcards</button>
  <button data-tab="snippets">Snippets</button>
  <button data-tab="ocr">OCR</button>
  <button data-tab="intel">Shodan / Censys</button>
  <button data-tab="pcap">PCAP Analyzer</button>
  <button data-tab="revpwn">Reverse / Pwn</button>
  <button data-tab="crawler">Web Crawler</button>
  <button data-tab="passcrypto">Password / Crypto Extra</button>
  <button data-tab="cloud">Cloud Audit</button>
  <button data-tab="ipa">IPA Autopsy</button>
  <button data-tab="reportsearch">Report / Search / Backup</button>
  <button data-tab="tools">Kali Tools</button>
</nav>
<main>
<section class="tab active" id="tab-dashboard">
  <div class="grid" id="stats"></div>
  <div class="card"><h2>Security status</h2><div id="security" class="muted">Loading...</div></div>
</section>

<section class="tab" id="tab-challenges">
  <div class="card"><h2>New challenge</h2>
    <div class="grid">
      <div><label>Name</label><input id="ch-name" placeholder="e.g. Lame (HTB)"></div>
      <div><label>Category</label><select id="ch-cat">
        <option>web</option><option>crypto</option><option>forensics</option>
        <option>reverse</option><option>pwn</option><option>mobile</option>
        <option>osint</option><option selected>misc</option></select></div>
      <div><label>Points</label><input id="ch-points" type="number" value="0"></div>
      <div><label>Target IP / host</label><input id="ch-target" placeholder="10.10.10.3"></div>
      <div><label>Flag format (regex)</label><input id="ch-flagfmt" placeholder="HTB\{[^}]+\}"></div>
    </div>
    <button class="action" data-action="addChallenge">Create challenge</button>
    <div id="ch-msg"></div>
  </div>
  <div class="card"><h2>Challenges</h2><div id="ch-list" class="muted">Loading...</div></div>
  <div class="card" id="ch-detail"><h2 id="ch-detail-title"></h2>
    <div class="grid">
      <div><label>Status</label><select id="ch-status">
        <option value="not_started">Not started</option><option value="in_progress">In progress</option>
        <option value="stuck">Stuck</option><option value="solved">Solved</option></select>
        <button class="action" data-action="setStatus">Update status</button></div>
      <div><label>Note</label><textarea id="ch-note"></textarea>
        <button class="action" data-action="addNote">Add note</button></div>
      <div><label>Flag</label><input id="ch-flag" placeholder="HTB{...}">
        <button class="action" data-action="addFlag">Record flag</button></div>
      <div><label>Loot kind</label><select id="loot-kind">
        <option>user</option><option>password</option><option>hash</option>
        <option>key</option><option>token</option><option>url</option><option>other</option></select>
        <label>Label</label><input id="loot-label">
        <label>Value</label><input id="loot-value">
        <button class="action" data-action="addLoot">Add loot (encrypted at rest)</button></div>
    </div>
    <p><a id="writeup-link" href="#" class="toxic-link">Download writeup (Markdown)</a>
    | <a id="pack-link" href="#" class="toxic-link">Export challenge pack</a>
    | <button class="ghost" data-action="challengeSimilar">Seen this before</button>
    | <button class="ghost" data-action="ctfdSubmit">Submit flag to CTFd</button></p>
    <div id="ch-extra"></div>
    <div id="ch-detail-body"></div>
  </div>
</section>

<section class="tab" id="tab-triage">
  <div class="card"><h2>Magic Triage</h2>
    <p class="muted">Select a file. It is analysed in memory and never written to disk.</p>
    <input type="file" id="triage-file">
    <button class="action" data-action="runTriage">Analyse file</button>
    <div id="triage-out"></div>
  </div>
</section>

<section class="tab" id="tab-crypto">
  <div class="card"><h2>Chained decoder</h2>
    <label>Encoded text (Base64 / Base32 / Hex / ROT13 / Caesar / URL / reversed)</label>
    <textarea id="decode-in"></textarea>
    <button class="action" data-action="runDecode">Decode</button><div id="decode-out"></div></div>
  <div class="grid">
    <div class="card"><h2>Hash identification</h2>
      <label>Hash</label><input id="hash-in">
      <button class="action" data-action="runHash">Identify</button><div id="hash-out"></div></div>
    <div class="card"><h2>Single-byte XOR</h2>
      <label>Data (hex or text)</label><input id="xor-in">
      <button class="action" data-action="runXor">Brute force</button><div id="xor-out"></div></div>
  </div>
  <div class="card"><h2>JWT decoder</h2>
    <label>Token</label><textarea id="jwt-in"></textarea>
    <button class="action" data-action="runJwt">Decode JWT</button><div id="jwt-out"></div></div>
  <div class="card"><h2>RSA assistant</h2>
    <div class="grid">
      <div><label>n</label><input id="rsa-n"></div><div><label>e</label><input id="rsa-e" value="65537"></div>
      <div><label>c</label><input id="rsa-c"></div><div><label>p (optional)</label><input id="rsa-p"></div>
      <div><label>q (optional)</label><input id="rsa-q"></div><div><label>d (optional)</label><input id="rsa-d"></div>
    </div>
    <button class="action" data-action="runRsa">Decrypt</button><div id="rsa-out"></div></div>
</section>

<section class="tab" id="tab-target">
  <div class="card"><h2>Target workspace (Hack The Box style)</h2>
    <div class="grid">
      <div><label>Target IP / hostname</label><input id="tg-target" placeholder="10.10.10.3"></div>
      <div><label>Open ports (comma separated)</label><input id="tg-ports" placeholder="21,22,80,445"></div>
    </div>
    <button class="action" data-action="runTarget">Generate recon plan and playbooks</button>
    <div id="target-out"></div></div>
  <div class="card"><h2>Reverse shell generator</h2>
    <div class="grid">
      <div><label>Listener host (your tun0 IP)</label><input id="rs-host" placeholder="10.10.14.5"></div>
      <div><label>Port</label><input id="rs-port" type="number" value="4444"></div>
    </div>
    <button class="action" data-action="runShells">Generate</button><div id="rs-out"></div></div>
</section>

<section class="tab" id="tab-web">
  <div class="card"><h2>ffuf command generator</h2>
    <label>Base URL</label><input id="ffuf-url" placeholder="http://10.10.10.3">
    <label>Wordlist</label><input id="ffuf-wl" value="/usr/share/seclists/Discovery/Web-Content/common.txt">
    <button class="action" data-action="runFfuf">Generate commands</button><div id="ffuf-out"></div></div>
  <div id="web-checklists"></div>
</section>

<section class="tab" id="tab-apk">
  <div class="card"><h2>APK Autopsy</h2>
    <p class="muted">Static analysis of the full package: manifest, permissions, exported
    components, DEX and native libraries, framework, URLs and embedded secrets.
    The file is analysed in memory only.</p>
    <input type="file" id="apk-file" accept=".apk,.zip">
    <button class="action" data-action="runApk">Analyse APK</button>
    <div id="apk-out"></div></div>
</section>

<section class="tab" id="tab-competition">
  <div class="card"><h2>Competition mode</h2>
    <div class="grid">
      <div><label>Competition name</label><input id="comp-name"></div>
      <div><label>Ends at (ISO 8601)</label><input id="comp-ends" placeholder="2026-12-14T20:00:00+02:00"></div>
    </div>
    <button class="action" data-action="setCompetition">Set competition</button>
    <button class="ghost" data-action="loadCompetition">Refresh summary</button>
    <div id="comp-out"></div></div>
</section>

<section class="tab" id="tab-operations">
  <div class="card"><h2>CTFd integration</h2>
    <p class="muted">The access token is stored encrypted in the local vault.</p>
    <div class="grid">
      <div><label>Base URL</label><input id="ctfd-url" placeholder="https://ctf.example.org"></div>
      <div><label>Access token</label><input id="ctfd-token" type="password"></div>
    </div>
    <button class="action" data-action="ctfdConfig">Save configuration</button>
    <button class="ghost" data-action="ctfdImport">Import challenges</button>
    <button class="ghost" data-action="ctfdScoreboard">Scoreboard</button>
    <div id="ctfd-out"></div></div>
  <div class="card"><h2>Challenge packs</h2>
    <p class="muted">Export from a challenge page, or import a pack file here.
    Encrypted packs require the passphrase used at export.</p>
    <label>Pack file</label><input type="file" id="pack-file" accept=".json">
    <label>Passphrase (if encrypted)</label><input id="pack-pass" type="password">
    <button class="action" data-action="importPack">Import pack</button>
    <div id="pack-out"></div></div>
  <div class="card"><h2>Seen this before</h2>
    <label>Keywords</label><input id="similar-q" placeholder="e.g. jwt rsa smb">
    <label>File SHA-256 (optional)</label><input id="similar-sha">
    <button class="action" data-action="runSimilar">Search past challenges</button>
    <div id="similar-out"></div></div>
</section>

<section class="tab" id="tab-terminal">
  <div class="card"><h2>Safe terminal</h2>
    <p class="muted">Allowlisted tools only, executed without a shell, with a timeout
    and an output cap. File-writing flags are blocked. Confirm explicitly before running.</p>
    <label>Command</label><input id="term-cmd" placeholder="nmap -sV 10.10.10.3">
    <div class="grid">
      <div><label>Challenge id (optional, for timeline and flag detection)</label>
      <input id="term-ch" type="number"></div>
      <div><label>Timeout (seconds)</label><input id="term-timeout" type="number" value="120"></div>
    </div>
    <label class="check"><input type="checkbox" id="term-confirm">
      I confirm this command targets a system I am authorised to test.</label>
    <button class="action" data-action="runTerminal">Run command</button>
    <div id="term-out"></div></div>
  <div class="card"><h2>Sandboxed execution</h2>
    <p class="muted">Run an unknown file with no network under bubblewrap or firejail.
    Running as root requires double confirmation.</p>
    <label>File path</label><input id="sb-path" placeholder="/home/kali/challenge.bin">
    <label class="check"><input type="checkbox" id="sb-confirm"> I confirm sandboxed execution.</label>
    <label class="check"><input type="checkbox" id="sb-root"> Double confirmation for root (only if applicable).</label>
    <button class="action" data-action="sandboxCommand">Build sandbox command</button>
    <button class="ghost" data-action="sandboxRun">Run in sandbox</button>
    <div id="sb-out"></div></div>
</section>

<section class="tab" id="tab-hex">
  <div class="card"><h2>Hex viewer, editor, diff and entropy</h2>
    <label>File A</label><input type="file" id="hex-a">
    <label>File B (for diff)</label><input type="file" id="hex-b">
    <div class="grid">
      <div><label>Edit offset</label><input id="hex-offset" type="number" value="0"></div>
      <div><label>Edit bytes (hex)</label><input id="hex-bytes" placeholder="4d5a"></div>
    </div>
    <button class="action" data-action="hexDump">Hex dump</button>
    <button class="ghost" data-action="hexEntropy">Entropy profile</button>
    <button class="ghost" data-action="hexDiff">Binary diff A/B</button>
    <button class="ghost" data-action="hexEdit">Apply edit and download copy</button>
    <div id="hex-out"></div></div>
</section>

<section class="tab" id="tab-crack">
  <div class="card"><h2>Hash cracking manager</h2>
    <div class="grid">
      <div><label>Hash</label><input id="crack-hash"></div>
      <div><label>Tool</label><select id="crack-tool"><option>john</option><option>hashcat</option></select></div>
      <div><label>Format / hashcat mode</label><input id="crack-format" placeholder="raw-md5 or 0"></div>
      <div><label>Wordlist</label><input id="crack-wl" value="/usr/share/wordlists/rockyou.txt"></div>
      <div><label>Challenge id (optional)</label><input id="crack-ch" type="number"></div>
    </div>
    <button class="action" data-action="crackCreate">Queue job</button>
    <button class="ghost" data-action="loadCrack">Refresh jobs</button>
    <div id="crack-out"></div></div>
</section>

<section class="tab" id="tab-playbooks">
  <div class="card"><h2>Advanced playbooks</h2>
    <label>Target (optional, substituted into commands)</label>
    <input id="pb-target" placeholder="10.10.10.3">
    <div id="pb-list" class="muted">Loading...</div>
    <div id="pb-out"></div></div>
</section>

<section class="tab" id="tab-oob">
  <div class="card"><h2>Out-of-band callback listener</h2>
    <p class="muted">Local listener under a random path for blind lab vulnerabilities.
    Binds to 127.0.0.1 by default. Binding elsewhere requires explicit opt-in.</p>
    <div class="grid">
      <div><label>Host</label><input id="oob-host" value="127.0.0.1"></div>
      <div><label>Port (0 = automatic)</label><input id="oob-port" type="number" value="0"></div>
    </div>
    <label class="check"><input type="checkbox" id="oob-remote">
      Allow binding to a non-local address (records all requests that reach it).</label>
    <button class="action" data-action="oobStart">Start listener</button>
    <button class="ghost" data-action="oobStatus">Refresh hits</button>
    <button class="ghost" data-action="oobStop">Stop listener</button>
    <div id="oob-out"></div></div>
</section>

__V030_SECTIONS__
<section class="tab" id="tab-agents">
  <div class="card"><h2>Specialist agent panel</h2>
    <p class="muted">Five specialists (web, Active Directory, forensics, crypto, APK)
    review the challenge in parallel; a critic then classifies every finding as
    confirmed, lead or false-positive. Agents propose only: no command is executed,
    and every proposed action requires your approval through the safe gate. Without
    a configured AI key (Hint Ladder tab), an offline rule-based panel answers.</p>
    <div class="grid">
      <div><label>Challenge id (optional)</label><input id="ag-ch" type="number"></div>
      <div><label>Specialists</label><div id="ag-list" class="muted">Loading...</div></div>
    </div>
    <label>Additional context (optional)</label><textarea id="ag-context"></textarea>
    <label class="check"><input type="checkbox" id="ag-consent">
      I consent to reviewing this challenge context with the panel, including
      sending it to my configured AI provider if one is set.</label>
    <button class="action" data-action="runAgents">Run panel review</button>
    <div id="ag-out"></div></div>
</section>

<section class="tab" id="tab-graph">
  <div class="card"><h2>Attack graph</h2>
    <p class="muted">Target, services, findings, credentials, flags and pivots from
    the challenge record. Secret values are masked. Click a node for detail;
    export as JSON or SVG.</p>
    <div class="grid">
      <div><label>Challenge id</label><input id="gr-ch" type="number"></div>
    </div>
    <label>nmap XML (optional, adds hosts and services)</label><textarea id="gr-xml"></textarea>
    <button class="action" data-action="loadGraph">Build attack graph</button>
    <button class="ghost" data-action="downloadGraph" data-arg="json">Export JSON</button>
    <button class="ghost" data-action="downloadGraph" data-arg="svg">Export SVG</button>
    <div id="gr-detail" class="muted"></div>
    <div id="gr-out" class="graph-wrap"></div></div>
</section>

<section class="tab" id="tab-credreuse">
  <div class="card"><h2>Credential reuse matrix</h2>
    <p class="muted">Try credentials from the loot store against the challenge
    target. Explicit confirmation, a hard attempt cap and a minimum delay apply.
    Repeated attempts can lock accounts: confirm the platform lockout policy first.</p>
    <div class="grid">
      <div><label>Challenge id</label><input id="cr-ch" type="number"></div>
      <div><label>Services (comma separated: ssh, ftp, smb, winrm, http)</label>
      <input id="cr-services" value="ssh,smb,winrm,http"></div>
      <div><label>Maximum attempts (hard cap 50)</label>
      <input id="cr-max" type="number" value="20"></div>
      <div><label>Delay between attempts (seconds, minimum 1)</label>
      <input id="cr-delay" type="number" value="2"></div>
    </div>
    <label class="check"><input type="checkbox" id="cr-confirm">
      I confirm these attempts target my challenge system and I accept the
      account-lockout risk.</label>
    <button class="action" data-action="credPlan">Build plan (masked)</button>
    <button class="ghost" data-action="credRun">Run confirmed attempts</button>
    <button class="ghost" data-action="credAttempts">Attempt history</button>
    <div id="cr-out"></div></div>
  <div class="card"><h2>Username and password profiling</h2>
    <div class="grid">
      <div><label>Real names (one per line)</label><textarea id="cr-names"></textarea></div>
      <div><label>Harvested words (one per line)</label><textarea id="cr-words"></textarea></div>
    </div>
    <button class="action" data-action="credGenerate">Generate candidates</button>
    <div id="cr-gen-out"></div></div>
</section>

<section class="tab" id="tab-apkdeep">
  <div class="card"><h2>APK deep lab</h2>
    <p class="muted">Emulator and device orchestration, automated UI exploration,
    memory-string templates and application-data extraction. Every device step
    requires confirmation through the safe gate. Emulator or owned device only.</p>
    <div class="grid">
      <div><label>APK path</label><input id="ad-apk" value="app.apk"></div>
      <div><label>Package name</label><input id="ad-pkg" value="com.example.app"></div>
      <div><label>AVD name (optional)</label><input id="ad-avd"></div>
      <div><label>Device serial (optional)</label><input id="ad-serial"></div>
      <div><label>Challenge id (optional, for timeline)</label>
      <input id="ad-ch" type="number"></div>
    </div>
    <button class="action" data-action="apkDeepPlan">Generate orchestration plan</button>
    <div id="ad-out"></div></div>
  <div class="card"><h2>Parse device output</h2>
    <div class="grid">
      <div><label>Output kind</label><select id="ad-kind">
        <option value="devices">adb devices</option>
        <option value="ui">uiautomator dump</option>
        <option value="logcat">logcat</option>
        <option value="memory">Frida memory strings</option></select></div>
    </div>
    <label>Output text</label><textarea id="ad-text"></textarea>
    <button class="action" data-action="apkDeepParse">Parse output</button>
    <div id="ad-parse-out"></div></div>
</section>


<section class="tab" id="tab-stego">
  <div class="card"><h2>Steganography laboratory</h2>
    <p class="muted">Built-in PNG/BMP least-significant-bit extraction across channel
    orders and bit orders, channel statistics, and WAV analysis with spectrogram,
    DTMF and Morse detection. External tool commands are presented for copying.</p>
    <input type="file" id="stego-file">
    <button data-action="runStego">Analyse file</button>
    <button class="ghost" data-action="stegoTools">Detect stego tools</button>
    <div id="stego-out"></div></div>
</section>
<section class="tab" id="tab-forensics">
  <div class="card"><h2>Advanced forensics</h2>
    <p class="muted">Volatility 3, YARA, capa and FLOSS command templates with output
    parsers, indicator extraction, and a unified timeline from text and CSV logs
    (including exported EVTX).</p>
    <div class="grid">
      <div><label>Memory image</label><input id="fo-image" value="memory.raw"></div>
      <div><label>YARA rules</label><input id="fo-rules" value="rules.yar"></div>
      <div><label>Sample / target</label><input id="fo-target" value="sample.bin"></div>
      <div><label>Output kind</label><select id="fo-kind">
        <option value="volatility">Volatility</option><option value="yara">YARA</option>
        <option value="capa">capa</option><option value="floss">FLOSS</option></select></div>
    </div>
    <label>Tool output, indicators, or log text</label>
    <textarea id="fo-text" rows="8"></textarea>
    <button data-action="forensicsCommands">Tool commands</button>
    <button class="ghost" data-action="forensicsParse">Parse output</button>
    <button class="ghost" data-action="forensicsIocs">Extract IOCs</button>
    <button class="ghost" data-action="forensicsTimeline">Build timeline</button>
    <button class="ghost" data-action="forensicsTools">Detect tools</button>
    <div id="fo-out"></div></div>
</section>
<section class="tab" id="tab-firmware">
  <div class="card"><h2>Firmware laboratory</h2>
    <p class="muted">Signature scanning (SquashFS, JFFS2, UBI, CramFS, ext, uImage,
    ELF, device tree), archive filesystem inventory with interesting paths,
    extraction plans, QEMU emulation plans, and UART/JTAG notes.</p>
    <input type="file" id="fw-file">
    <button data-action="runFirmware">Analyse firmware</button>
    <div class="grid"><div><label>QEMU architecture</label>
      <select id="fw-arch"><option>arm</option><option>mips</option>
      <option>mipsel</option><option>x86_64</option><option>ppc</option></select></div></div>
    <button class="ghost" data-action="firmwareQemu">QEMU plan</button>
    <button class="ghost" data-action="firmwareTools">Detect tools and hardware notes</button>
    <div id="fw-out"></div></div>
</section>
<section class="tab" id="tab-cryptoadv">
  <div class="card"><h2>Advanced cryptography</h2>
    <p class="muted">RSA Wiener, Hastad broadcast, batch-GCD common factor and
    Franklin-Reiter attacks; local padding-oracle, ECB cut-and-paste and CBC
    bit-flipping laboratories; MD5/SHA-1 length extension.</p>
    <div class="grid">
      <div><label>Action</label><select id="ca-action">
        <option value="wiener">RSA Wiener</option>
        <option value="hastad">RSA Hastad</option>
        <option value="common-factor">RSA common factor</option>
        <option value="franklin-reiter">Franklin-Reiter</option>
        <option value="padding-oracle">Padding-oracle laboratory</option>
        <option value="ecb-lab">ECB cut-and-paste laboratory</option>
        <option value="cbc-lab">CBC bit-flipping laboratory</option>
        <option value="length-extension">Length extension</option></select></div>
      <div><label>n</label><input id="ca-n"></div>
      <div><label>e</label><input id="ca-e" value="3"></div>
      <div><label>c / c1</label><input id="ca-c"></div>
      <div><label>c2</label><input id="ca-c2"></div>
      <div><label>a (related message)</label><input id="ca-a" value="1"></div>
      <div><label>b (related message)</label><input id="ca-b"></div>
    </div>
    <label>Hastad pairs or moduli (JSON list; pairs as [[n,c],...])</label>
    <textarea id="ca-list" rows="3"></textarea>
    <div class="grid">
      <div><label>Laboratory plaintext</label>
      <input id="ca-plain" value="phantom{padding_oracle_lab}"></div>
      <div><label>Length-extension algorithm</label>
      <select id="ca-algo"><option>md5</option><option>sha1</option></select></div>
      <div><label>Original hash</label><input id="ca-hash"></div>
      <div><label>Known data length</label><input id="ca-origlen" type="number" value="0"></div>
      <div><label>Append</label><input id="ca-append"></div>
      <div><label>Secret length (optional)</label><input id="ca-secretlen" type="number"></div>
    </div>
    <button data-action="runCryptoAdv">Run</button>
    <div id="ca-out"></div></div>
</section>
<section class="tab" id="tab-mapping">
  <div class="card"><h2>MITRE ATT&amp;CK and CWE mapping</h2>
    <p class="muted">Map findings, Web Lab checklists and advanced playbooks to
    MITRE ATT&amp;CK techniques and CWE weaknesses with formal remediation.
    Writeups include this mapping automatically.</p>
    <label>Finding description</label>
    <textarea id="map-text" rows="3" placeholder="SQL injection in the login form"></textarea>
    <button data-action="runMapping">Map finding</button>
    <div class="grid">
      <div><label>Checklist key</label><input id="map-checklist" placeholder="sqli"></div>
      <div><label>Playbook key</label><input id="map-playbook" placeholder="linux_privesc"></div>
    </div>
    <button class="ghost" data-action="mappingChecklist">Map checklist</button>
    <button class="ghost" data-action="mappingPlaybook">Map playbook</button>
    <div id="map-out"></div></div>
</section>
<section class="tab" id="tab-flashcards">
  <div class="card"><h2>Flashcards (spaced repetition)</h2>
    <p class="muted">SM-2 scheduling. Generate cards from challenge notes or seed
    the technique deck, then grade due cards from 0 (forgot) to 5 (perfect).</p>
    <div class="grid">
      <div><label>Front</label><input id="fc-front"></div>
      <div><label>Back</label><input id="fc-back"></div>
      <div><label>Tags</label><input id="fc-tags"></div>
      <div><label>Challenge id (from notes)</label><input id="fc-ch" type="number"></div>
    </div>
    <button data-action="flashcardAdd">Add card</button>
    <button class="ghost" data-action="flashcardSeed">Seed technique deck</button>
    <button class="ghost" data-action="flashcardFromNotes">Generate from notes</button>
    <button class="ghost" data-action="loadFlashcards">Refresh due cards</button>
    <div id="fc-out"></div></div>
</section>
<section class="tab" id="tab-snippets">
  <div class="card"><h2>Snippet library</h2>
    <p class="muted">Personal, searchable, tagged snippets with {{variable}}
    rendering. Single allowlisted commands may run through the safe gate after
    confirmation; everything else is copy-ready.</p>
    <div class="grid">
      <div><label>Name</label><input id="sn-name"></div>
      <div><label>Language</label><input id="sn-lang" value="shell"></div>
      <div><label>Tags</label><input id="sn-tags"></div>
      <div><label>Search</label><input id="sn-q"></div>
    </div>
    <label>Body</label><textarea id="sn-body" rows="4"></textarea>
    <label>Variables (JSON object)</label><textarea id="sn-vars" rows="2">{}</textarea>
    <label class="check"><input type="checkbox" id="sn-confirm">
      Confirm execution through the safe gate</label>
    <button data-action="snippetAdd">Add snippet</button>
    <button class="ghost" data-action="snippetSeed">Seed examples</button>
    <button class="ghost" data-action="loadSnippets">List / search</button>
    <button class="ghost" data-action="snippetRender">Render</button>
    <button class="ghost" data-action="snippetRun">Run</button>
    <div id="sn-out"></div></div>
</section>
<section class="tab" id="tab-ocr">
  <div class="card"><h2>Optical character recognition</h2>
    <p class="muted">Runs tesseract through the safe gate on an uploaded image
    after confirmation, and extracts flags, URLs and e-mail addresses. If
    tesseract is absent, the install command is shown.</p>
    <input type="file" id="ocr-file">
    <div class="grid"><div><label>Language</label><input id="ocr-lang" value="eng"></div></div>
    <label class="check"><input type="checkbox" id="ocr-confirm">
      Confirm OCR execution</label>
    <button data-action="runOcr">Run OCR</button>
    <button class="ghost" data-action="ocrStatus">Detect tesseract</button>
    <div id="ocr-out"></div></div>
</section>
<section class="tab" id="tab-intel">
  <div class="card"><h2>Shodan and Censys</h2>
    <p class="muted">Lookups run only on explicit request with confirmation.
    API keys are stored encrypted in the vault and never displayed.</p>
    <div class="grid">
      <div><label>Provider</label><select id="intel-provider">
        <option value="shodan">Shodan</option><option value="censys">Censys</option></select></div>
      <div><label>API key / secret</label><input id="intel-key" type="password"></div>
      <div><label>Censys API id</label><input id="intel-id"></div>
      <div><label>IP address</label><input id="intel-ip"></div>
      <div><label>Shodan search query</label><input id="intel-query"></div>
    </div>
    <label class="check"><input type="checkbox" id="intel-confirm">
      Confirm external lookup request</label>
    <button data-action="intelConfig">Save key (encrypted)</button>
    <button class="ghost" data-action="intelStatus">Status</button>
    <button class="ghost" data-action="intelShodanHost">Shodan host</button>
    <button class="ghost" data-action="intelShodanSearch">Shodan search</button>
    <button class="ghost" data-action="intelCensysHost">Censys host</button>
    <div id="intel-out"></div></div>
</section>

<section class="tab" id="tab-pcap">
  <div class="card"><h2>PCAP analyzer</h2>
    <p class="muted">Built-in PCAP and PCAPNG dissection: Ethernet, IP, TCP, UDP, DNS, HTTP and TLS SNI, with conversations, credentials, flags and transferred files. Analysis is in memory.</p>
    <input type="file" id="pcap-file">
    <button class="action" data-action="runPcap">Analyze capture</button>
    <div id="pcap-out"></div></div>
</section>
<section class="tab" id="tab-revpwn">
  <div class="card"><h2>Reverse lab (ELF / PE)</h2>
    <p class="muted">Sections, imports, exports, symbols, protections and strings with offsets.</p>
    <input type="file" id="rev-file">
    <button class="action" data-action="runReverse">Analyze binary</button>
    <button class="ghost" data-action="reverseTools">Detect tools</button>
    <div id="rev-out"></div></div>
  <div class="card"><h2>Pwn lab</h2>
    <div class="grid">
      <div><label>Action</label><select id="pwn-action">
        <option value="cyclic">Cyclic pattern</option>
        <option value="cyclic-find">Cyclic find offset</option>
        <option value="rop">ROP gadgets (hex bytes)</option>
        <option value="xor-shellcode">XOR shellcode encoder</option>
        <option value="format-string">Format-string helper</option>
        <option value="libc">Libc leak calculator</option></select></div>
      <div><label>Length / offset</label><input id="pwn-length" type="number" value="100"></div>
      <div><label>Value / leak / symbol input</label><input id="pwn-value" placeholder="0x61616162 or leak address"></div>
      <div><label>Symbol</label><input id="pwn-symbol" value="puts"></div>
      <div><label>Architecture</label><input id="pwn-arch" value="x86_64"></div>
    </div>
    <label>Hex bytes (ROP / shellcode)</label><textarea id="pwn-hex"></textarea>
    <button class="action" data-action="runPwn">Run</button>
    <div id="pwn-out"></div></div>
</section>
<section class="tab" id="tab-crawler">
  <div class="card"><h2>Web crawler</h2>
    <p class="muted">Same-origin crawl of a challenge target after explicit confirmation. Cloud metadata hosts are blocked.</p>
    <div class="grid">
      <div><label>Start URL</label><input id="cr-url" placeholder="http://10.10.10.3/"></div>
      <div><label>Maximum depth</label><input id="cr-depth" type="number" value="2"></div>
      <div><label>Maximum pages</label><input id="cr-pages" type="number" value="30"></div>
      <div><label>Authenticated header (optional, Name: value)</label><input id="cr-auth"></div>
    </div>
    <label class="check"><input type="checkbox" id="cr-confirm"> Confirm crawl of this challenge target</label>
    <button class="action" data-action="runCrawler">Crawl</button>
    <div id="crawler-out"></div></div>
  <div class="card"><h2>API document analysis</h2>
    <label>OpenAPI or GraphQL introspection JSON</label><textarea id="api-doc" rows="7"></textarea>
    <button class="action" data-action="analyzeOpenapi">Analyze OpenAPI</button>
    <button class="ghost" data-action="analyzeGraphql">Analyze GraphQL</button>
    <button class="ghost" data-action="graphqlQuery">Show introspection query</button>
    <div id="api-doc-out"></div></div>
</section>
<section class="tab" id="tab-passcrypto">
  <div class="card"><h2>Password lab</h2>
    <div class="grid">
      <div><label>Action</label><select id="pw-action">
        <option value="analyze">Analyze password</option>
        <option value="mutate">Mutations</option>
        <option value="rules">Hashcat rules</option>
        <option value="usernames">Usernames from names</option>
        <option value="markov">Markov candidates</option></select></div>
      <div><label>Password</label><input id="pw-password" type="password"></div>
      <div><label>Words / names (comma separated)</label><input id="pw-words"></div>
      <div><label>Count / limit</label><input id="pw-count" type="number" value="50"></div>
    </div>
    <button class="action" data-action="runPassword">Run</button>
    <div id="pw-out"></div></div>
  <div class="card"><h2>Crypto extra</h2>
    <div class="grid">
      <div><label>Action</label><select id="ce-action">
        <option value="mt">MT19937 clone</option>
        <option value="lcg">LCG crack</option>
        <option value="ecc">ECC small subgroup</option>
        <option value="timing">Timing analysis</option></select></div>
      <div><label>Count / secret</label><input id="ce-count" type="number" value="10"></div>
    </div>
    <label>Outputs / states / timing samples</label><textarea id="ce-input" rows="5"></textarea>
    <button class="action" data-action="runCryptoExtra">Run</button>
    <div id="ce-out"></div></div>
</section>
<section class="tab" id="tab-cloud">
  <div class="card"><h2>Cloud and container audit (offline)</h2>
    <p class="muted">Static audit of a Dockerfile, Kubernetes YAML, Terraform or AWS policy JSON. Nothing leaves this machine.</p>
    <div class="grid"><div><label>Filename</label><input id="cloud-name" value="Dockerfile"></div></div>
    <label>Content</label><textarea id="cloud-text" rows="10"></textarea>
    <button class="action" data-action="runCloud">Audit</button>
    <div id="cloud-out"></div></div>
</section>
<section class="tab" id="tab-ipa">
  <div class="card"><h2>IPA autopsy</h2>
    <p class="muted">Static iOS package analysis: Info.plist, entitlements, URL schemes, frameworks, Mach-O, URLs, secrets and findings.</p>
    <input type="file" id="ipa-file">
    <button class="action" data-action="runIpa">Analyze IPA</button>
    <div id="ipa-out"></div></div>
</section>
<section class="tab" id="tab-reportsearch">
  <div class="card"><h2>Professional report</h2>
    <div class="grid">
      <div><label>Challenge id (optional)</label><input id="rep-ch"></div>
      <div><label>Title</label><input id="rep-title" value="Djn Phantom Security Report"></div>
    </div>
    <label>Findings JSON list (optional)</label><textarea id="rep-findings" rows="4"></textarea>
    <button class="action" data-action="downloadReport">Download printable HTML report</button>
    <div id="rep-out"></div></div>
  <div class="card"><h2>Global search</h2>
    <p class="muted">Searches challenges, notes, masked loot, snippets and flashcards. Loot values are never shown in full.</p>
    <label>Query</label><input id="gs-q">
    <button class="action" data-action="runSearch">Search</button>
    <div id="gs-out"></div></div>
  <div class="card"><h2>Encrypted backup</h2>
    <div class="grid">
      <div><label>Backup passphrase</label><input id="bk-pass" type="password"></div>
      <div><label>Backup file to restore</label><input type="file" id="bk-file"></div>
    </div>
    <label class="check"><input type="checkbox" id="bk-replace"> Replace existing records on restore</label>
    <button class="action" data-action="exportBackup">Export encrypted backup</button>
    <button class="ghost" data-action="importBackup">Restore backup</button>
    <button class="ghost" data-action="loadShortcuts">Keyboard shortcuts</button>
    <div id="bk-out"></div></div>
</section>
<section class="tab" id="tab-tools">
  <div class="card"><h2>Kali tool inventory</h2><div id="tools-out" class="muted">Loading...</div></div>
</section>
</main>
<div id="palette"><div class="palette-box">
  <input id="palette-input" placeholder="Search modules, tools and checklists...">
  <div id="palette-items"></div>
</div></div>
<script src="/static/app.js"></script>
</body>
</html>
"""
