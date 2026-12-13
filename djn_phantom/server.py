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

    # ---------- helpers ----------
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
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict):
        self._send(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _error(self, code: int, message: str):
        self._json(code, {"error": message})

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        return host in ("127.0.0.1", "localhost", "::1", "[::1]")

    def _authenticated(self) -> bool:
        if self.headers.get("X-Phantom-Token") == self.server.session_token:
            return True
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "phantom_session" and secrets.compare_digest(
                    value, self.server.session_token):
                return True
        return False

    def _csrf_ok(self) -> bool:
        if self.headers.get("X-Phantom-Token") == self.server.session_token:
            return True
        return secrets.compare_digest(self.headers.get("X-Phantom-CSRF") or "",
                                      self.server.csrf_token)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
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

    # ---------- routing ----------
    def do_GET(self):
        try:
            self._route_get()
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:  # pragma: no cover
            self._error(500, f"Internal error: {exc}")

    def do_POST(self):
        try:
            self._route_post()
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:  # pragma: no cover
            self._error(500, f"Internal error: {exc}")

    def _route_get(self):
        if not self._host_ok():
            return self._error(403, "Forbidden host.")
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path == "/" and query.get("token", [""])[0] == self.server.session_token:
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
        # ----- v0.3.0 -----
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
        # ----- v1.0.0 -----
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

        # ----- v1.1.0 -----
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
        # ----- v1.2.0 -----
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
        # ----- v0.2.0 -----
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
        # ----- v0.3.0 -----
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
        # ----- v1.0.0 -----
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
        # ----- v1.1.0 -----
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
        # ----- v1.2.0 -----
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
<title>Djn Phantom</title><style>body{background:#07060d;color:#e6e2f5;
font-family:system-ui,sans-serif;display:grid;place-items:center;height:100vh;margin:0}
main{max-width:34rem;padding:2rem;border:1px solid #3b2d63;border-radius:12px;background:#0e0b1c}
h1{color:#b79cff}code{color:#7dff9a}</style></head><body><main>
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
    <button class="action" onclick="teamStart()">Start team service</button>
    <button class="ghost" onclick="teamSync()">Synchronise now</button>
    <button class="ghost" onclick="teamStatus()">Status</button>
    <button class="ghost" onclick="teamStop()">Stop service</button>
    <div id="team-out"></div></div>
</section>

<section class="tab" id="tab-training">
  <div class="card"><h2>Training mode</h2>
    <div class="guide">Graded built-in challenges. Flags are verified by hash;
    XP, badges and the skill tree track progress.</div>
    <button class="action" onclick="loadTraining()">Load training</button>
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
    <button class="action" onclick="apkDyn()">Generate templates and repack plan</button>
    <button class="ghost" onclick="apkDynTools()">Detect tools</button>
    <div id="dyn-out"></div></div>
  <div class="card"><h2>Manifest patch</h2>
    <label>Decoded AndroidManifest.xml</label><textarea id="dyn-manifest"></textarea>
    <label class="check"><input type="checkbox" id="dyn-debug" checked> Set debuggable</label>
    <label class="check"><input type="checkbox" id="dyn-clear"> Permit cleartext traffic</label>
    <button class="action" onclick="apkPatch()">Patch manifest</button>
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
    <button class="action" onclick="httpSend()">Send request</button>
    <button class="ghost" onclick="httpHistory()">History</button>
    <div id="http-out"></div></div>
  <div class="card"><h2>Compare responses and import HAR</h2>
    <div class="grid">
      <div><label>First history id</label><input id="http-first" type="number"></div>
      <div><label>Second history id</label><input id="http-second" type="number"></div>
    </div>
    <button class="action" onclick="httpCompare()">Compare</button>
    <label>HAR file content</label><textarea id="http-har"></textarea>
    <button class="ghost" onclick="httpHar()">Import HAR (nothing is sent)</button>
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
    <button class="action" onclick="runOsint()">Generate</button>
    <label>Photo for EXIF GPS extraction</label><input type="file" id="osint-file" accept="image/jpeg">
    <button class="ghost" onclick="osintExif()">Extract EXIF GPS</button>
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
    <button class="action" onclick="aiConfig()">Save provider configuration</button>
    <button class="ghost" onclick="getHint()">Request hint</button>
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
    <button class="action" onclick="pluginVerify()">Verify signature</button>
    <button class="ghost" onclick="pluginRun()">Run plugin</button>
    <div id="pl-out"></div></div>
</section>

<section class="tab" id="tab-netmap">
  <div class="card"><h2>Network map</h2>
    <label>nmap XML output (nmap -oX - ...)</label><textarea id="nm-xml"></textarea>
    <button class="action" onclick="runNetmap()">Render map</button>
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
    <button class="action" onclick="recipeRun()">Run recipe</button>
    <button class="ghost" onclick="recipeSave()">Save recipe</button>
    <button class="ghost" onclick="recipeList()">List saved recipes</button>
    <button class="ghost" onclick="recipeExport()">Export as JSON</button>
    <button class="ghost" onclick="recipeSyncFromJson()">Load chain from JSON</button>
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
<style>
:root{--bg:#07060d;--panel:#0e0b1c;--panel2:#14102a;--line:#3b2d63;--text:#e6e2f5;
--muted:#a79fc4;--violet:#8b5cf6;--violet2:#b79cff;--toxic:#7dff9a;--danger:#ff7d9c}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 600px at 80% -10%,#241547 0,var(--bg) 55%);
color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:1.4rem 2rem;border-bottom:1px solid var(--line);display:flex;
justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:.5rem}
h1{margin:0;font-size:1.7rem;letter-spacing:.04em}h1 span{color:var(--violet2)}
.sub{color:var(--muted);font-size:.9rem}.ver{color:var(--toxic);font-family:ui-monospace,monospace}
nav{display:flex;gap:.4rem;flex-wrap:wrap;padding:.8rem 2rem 0}
nav button{background:var(--panel);color:var(--muted);border:1px solid var(--line);
padding:.55rem 1rem;border-radius:999px;cursor:pointer;font-size:.95rem}
nav button.active{background:var(--violet);color:#fff;border-color:var(--violet)}
main{padding:1.2rem 2rem 3rem;max-width:1200px;margin:auto}
section.tab{display:none}section.tab.active{display:block}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;
padding:1.1rem 1.2rem;margin-bottom:1rem}
h2{margin:.1rem 0 1rem;font-size:1.15rem;color:var(--violet2)}
label{display:block;color:var(--muted);font-size:.85rem;margin:.6rem 0 .25rem}
input,select,textarea{width:100%;background:var(--panel2);border:1px solid var(--line);
color:var(--text);border-radius:8px;padding:.55rem .7rem;font:inherit}
textarea{min-height:5rem}button.action{background:var(--violet);color:#fff;border:0;
padding:.6rem 1.2rem;border-radius:8px;cursor:pointer;margin-top:.8rem;font:inherit}
button.ghost{background:transparent;color:var(--violet2);border:1px solid var(--line);
padding:.45rem .9rem;border-radius:8px;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
pre{background:#05040a;border:1px solid var(--line);border-radius:10px;padding:1rem;
overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:.86rem;line-height:1.5}
code{color:var(--toxic);font-family:ui-monospace,monospace}
.cmd{display:flex;justify-content:space-between;gap:1rem;align-items:center;
background:#05040a;border:1px solid var(--line);border-radius:8px;padding:.5rem .8rem;margin:.4rem 0}
.cmd code{word-break:break-all}.muted{color:var(--muted)}.err{color:var(--danger)}
table{width:100%;border-collapse:collapse}td,th{padding:.45rem .6rem;border-bottom:1px solid var(--line);text-align:left}
.pill{display:inline-block;padding:.1rem .6rem;border-radius:999px;border:1px solid var(--line);font-size:.8rem}
.ok{color:var(--toxic)}.bad{color:var(--danger)}
ul{line-height:1.7}.stat{font-size:2rem;color:var(--violet2)}
#palette{display:none;position:fixed;inset:0;background:rgba(3,2,8,.8);z-index:50}
#palette.open{display:block}.palette-box{max-width:640px;margin:10vh auto;background:var(--panel);
border:1px solid var(--line);border-radius:14px;padding:1rem}
.palette-item{padding:.6rem .8rem;border-radius:8px;cursor:pointer}
.palette-item:hover,.palette-item.sel{background:var(--panel2)}
.check{display:flex;gap:.5rem;align-items:center;margin-top:.8rem;color:var(--muted)}
.check input{width:auto}
body.pro .guide{display:none}body.pro .card{padding:.7rem .9rem}
body.pro main{max-width:1400px}.guide{border-left:3px solid var(--violet);
padding:.4rem .8rem;color:var(--muted);margin:.6rem 0}
.recipe-chain{min-height:3rem;border:1px dashed var(--line);border-radius:10px;padding:.6rem}
.recipe-step{display:flex;gap:.6rem;align-items:center;background:var(--panel2);
border:1px solid var(--line);border-radius:8px;padding:.45rem .7rem;margin:.35rem 0;cursor:grab}
.recipe-step.dragging{opacity:.45}.recipe-step input{flex:1}
.op-palette{display:flex;flex-wrap:wrap;gap:.35rem;margin:.5rem 0}
.graph-wrap{overflow:auto}.graph-node:hover rect{stroke-width:2.5}
</style>
</head>
<body>
<header>
  <div><h1>Djn <span>Phantom</span></h1>
  <div class="sub">CTF operations console for Kali Linux. Local only. Execution requires explicit confirmation through the safe gate. Press Ctrl+K for the command palette.</div></div>
  <div><span class="ver">v__VERSION__</span>
  <select id="ui-mode" onchange="setMode(this.value)" style="width:auto;margin-left:1rem">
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
    <button class="action" onclick="addChallenge()">Create challenge</button>
    <div id="ch-msg"></div>
  </div>
  <div class="card"><h2>Challenges</h2><div id="ch-list" class="muted">Loading...</div></div>
  <div class="card" id="ch-detail" style="display:none"><h2 id="ch-detail-title"></h2>
    <div class="grid">
      <div><label>Status</label><select id="ch-status">
        <option value="not_started">Not started</option><option value="in_progress">In progress</option>
        <option value="stuck">Stuck</option><option value="solved">Solved</option></select>
        <button class="action" onclick="setStatus()">Update status</button></div>
      <div><label>Note</label><textarea id="ch-note"></textarea>
        <button class="action" onclick="addNote()">Add note</button></div>
      <div><label>Flag</label><input id="ch-flag" placeholder="HTB{...}">
        <button class="action" onclick="addFlag()">Record flag</button></div>
      <div><label>Loot kind</label><select id="loot-kind">
        <option>user</option><option>password</option><option>hash</option>
        <option>key</option><option>token</option><option>url</option><option>other</option></select>
        <label>Label</label><input id="loot-label">
        <label>Value</label><input id="loot-value">
        <button class="action" onclick="addLoot()">Add loot (encrypted at rest)</button></div>
    </div>
    <p><a id="writeup-link" href="#" style="color:var(--toxic)">Download writeup (Markdown)</a>
    | <a id="pack-link" href="#" style="color:var(--toxic)">Export challenge pack</a>
    | <button class="ghost" onclick="challengeSimilar()">Seen this before</button>
    | <button class="ghost" onclick="ctfdSubmit()">Submit flag to CTFd</button></p>
    <div id="ch-extra"></div>
    <div id="ch-detail-body"></div>
  </div>
</section>

<section class="tab" id="tab-triage">
  <div class="card"><h2>Magic Triage</h2>
    <p class="muted">Select a file. It is analysed in memory and never written to disk.</p>
    <input type="file" id="triage-file">
    <button class="action" onclick="runTriage()">Analyse file</button>
    <div id="triage-out"></div>
  </div>
</section>

<section class="tab" id="tab-crypto">
  <div class="card"><h2>Chained decoder</h2>
    <label>Encoded text (Base64 / Base32 / Hex / ROT13 / Caesar / URL / reversed)</label>
    <textarea id="decode-in"></textarea>
    <button class="action" onclick="runDecode()">Decode</button><div id="decode-out"></div></div>
  <div class="grid">
    <div class="card"><h2>Hash identification</h2>
      <label>Hash</label><input id="hash-in">
      <button class="action" onclick="runHash()">Identify</button><div id="hash-out"></div></div>
    <div class="card"><h2>Single-byte XOR</h2>
      <label>Data (hex or text)</label><input id="xor-in">
      <button class="action" onclick="runXor()">Brute force</button><div id="xor-out"></div></div>
  </div>
  <div class="card"><h2>JWT decoder</h2>
    <label>Token</label><textarea id="jwt-in"></textarea>
    <button class="action" onclick="runJwt()">Decode JWT</button><div id="jwt-out"></div></div>
  <div class="card"><h2>RSA assistant</h2>
    <div class="grid">
      <div><label>n</label><input id="rsa-n"></div><div><label>e</label><input id="rsa-e" value="65537"></div>
      <div><label>c</label><input id="rsa-c"></div><div><label>p (optional)</label><input id="rsa-p"></div>
      <div><label>q (optional)</label><input id="rsa-q"></div><div><label>d (optional)</label><input id="rsa-d"></div>
    </div>
    <button class="action" onclick="runRsa()">Decrypt</button><div id="rsa-out"></div></div>
</section>

<section class="tab" id="tab-target">
  <div class="card"><h2>Target workspace (Hack The Box style)</h2>
    <div class="grid">
      <div><label>Target IP / hostname</label><input id="tg-target" placeholder="10.10.10.3"></div>
      <div><label>Open ports (comma separated)</label><input id="tg-ports" placeholder="21,22,80,445"></div>
    </div>
    <button class="action" onclick="runTarget()">Generate recon plan and playbooks</button>
    <div id="target-out"></div></div>
  <div class="card"><h2>Reverse shell generator</h2>
    <div class="grid">
      <div><label>Listener host (your tun0 IP)</label><input id="rs-host" placeholder="10.10.14.5"></div>
      <div><label>Port</label><input id="rs-port" type="number" value="4444"></div>
    </div>
    <button class="action" onclick="runShells()">Generate</button><div id="rs-out"></div></div>
</section>

<section class="tab" id="tab-web">
  <div class="card"><h2>ffuf command generator</h2>
    <label>Base URL</label><input id="ffuf-url" placeholder="http://10.10.10.3">
    <label>Wordlist</label><input id="ffuf-wl" value="/usr/share/seclists/Discovery/Web-Content/common.txt">
    <button class="action" onclick="runFfuf()">Generate commands</button><div id="ffuf-out"></div></div>
  <div id="web-checklists"></div>
</section>

<section class="tab" id="tab-apk">
  <div class="card"><h2>APK Autopsy</h2>
    <p class="muted">Static analysis of the full package: manifest, permissions, exported
    components, DEX and native libraries, framework, URLs and embedded secrets.
    The file is analysed in memory only.</p>
    <input type="file" id="apk-file" accept=".apk,.zip">
    <button class="action" onclick="runApk()">Analyse APK</button>
    <div id="apk-out"></div></div>
</section>

<section class="tab" id="tab-competition">
  <div class="card"><h2>Competition mode</h2>
    <div class="grid">
      <div><label>Competition name</label><input id="comp-name"></div>
      <div><label>Ends at (ISO 8601)</label><input id="comp-ends" placeholder="2026-12-14T20:00:00+02:00"></div>
    </div>
    <button class="action" onclick="setCompetition()">Set competition</button>
    <button class="ghost" onclick="loadCompetition()">Refresh summary</button>
    <div id="comp-out"></div></div>
</section>

<section class="tab" id="tab-operations">
  <div class="card"><h2>CTFd integration</h2>
    <p class="muted">The access token is stored encrypted in the local vault.</p>
    <div class="grid">
      <div><label>Base URL</label><input id="ctfd-url" placeholder="https://ctf.example.org"></div>
      <div><label>Access token</label><input id="ctfd-token" type="password"></div>
    </div>
    <button class="action" onclick="ctfdConfig()">Save configuration</button>
    <button class="ghost" onclick="ctfdImport()">Import challenges</button>
    <button class="ghost" onclick="ctfdScoreboard()">Scoreboard</button>
    <div id="ctfd-out"></div></div>
  <div class="card"><h2>Challenge packs</h2>
    <p class="muted">Export from a challenge page, or import a pack file here.
    Encrypted packs require the passphrase used at export.</p>
    <label>Pack file</label><input type="file" id="pack-file" accept=".json">
    <label>Passphrase (if encrypted)</label><input id="pack-pass" type="password">
    <button class="action" onclick="importPack()">Import pack</button>
    <div id="pack-out"></div></div>
  <div class="card"><h2>Seen this before</h2>
    <label>Keywords</label><input id="similar-q" placeholder="e.g. jwt rsa smb">
    <label>File SHA-256 (optional)</label><input id="similar-sha">
    <button class="action" onclick="runSimilar()">Search past challenges</button>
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
    <button class="action" onclick="runTerminal()">Run command</button>
    <div id="term-out"></div></div>
  <div class="card"><h2>Sandboxed execution</h2>
    <p class="muted">Run an unknown file with no network under bubblewrap or firejail.
    Running as root requires double confirmation.</p>
    <label>File path</label><input id="sb-path" placeholder="/home/kali/challenge.bin">
    <label class="check"><input type="checkbox" id="sb-confirm"> I confirm sandboxed execution.</label>
    <label class="check"><input type="checkbox" id="sb-root"> Double confirmation for root (only if applicable).</label>
    <button class="action" onclick="sandboxCommand()">Build sandbox command</button>
    <button class="ghost" onclick="sandboxRun()">Run in sandbox</button>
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
    <button class="action" onclick="hexDump()">Hex dump</button>
    <button class="ghost" onclick="hexEntropy()">Entropy profile</button>
    <button class="ghost" onclick="hexDiff()">Binary diff A/B</button>
    <button class="ghost" onclick="hexEdit()">Apply edit and download copy</button>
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
    <button class="action" onclick="crackCreate()">Queue job</button>
    <button class="ghost" onclick="loadCrack()">Refresh jobs</button>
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
    <button class="action" onclick="oobStart()">Start listener</button>
    <button class="ghost" onclick="oobStatus()">Refresh hits</button>
    <button class="ghost" onclick="oobStop()">Stop listener</button>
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
    <button class="action" onclick="runAgents()">Run panel review</button>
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
    <button class="action" onclick="loadGraph()">Build attack graph</button>
    <button class="ghost" onclick="downloadGraph('json')">Export JSON</button>
    <button class="ghost" onclick="downloadGraph('svg')">Export SVG</button>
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
    <button class="action" onclick="credPlan()">Build plan (masked)</button>
    <button class="ghost" onclick="credRun()">Run confirmed attempts</button>
    <button class="ghost" onclick="credAttempts()">Attempt history</button>
    <div id="cr-out"></div></div>
  <div class="card"><h2>Username and password profiling</h2>
    <div class="grid">
      <div><label>Real names (one per line)</label><textarea id="cr-names"></textarea></div>
      <div><label>Harvested words (one per line)</label><textarea id="cr-words"></textarea></div>
    </div>
    <button class="action" onclick="credGenerate()">Generate candidates</button>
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
    <button class="action" onclick="apkDeepPlan()">Generate orchestration plan</button>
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
    <button class="action" onclick="apkDeepParse()">Parse output</button>
    <div id="ad-parse-out"></div></div>
</section>


<section class="tab" id="tab-stego">
  <div class="card"><h2>Steganography laboratory</h2>
    <p class="muted">Built-in PNG/BMP least-significant-bit extraction across channel
    orders and bit orders, channel statistics, and WAV analysis with spectrogram,
    DTMF and Morse detection. External tool commands are presented for copying.</p>
    <input type="file" id="stego-file">
    <button onclick="runStego()">Analyse file</button>
    <button class="ghost" onclick="stegoTools()">Detect stego tools</button>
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
    <button onclick="forensicsCommands()">Tool commands</button>
    <button class="ghost" onclick="forensicsParse()">Parse output</button>
    <button class="ghost" onclick="forensicsIocs()">Extract IOCs</button>
    <button class="ghost" onclick="forensicsTimeline()">Build timeline</button>
    <button class="ghost" onclick="forensicsTools()">Detect tools</button>
    <div id="fo-out"></div></div>
</section>
<section class="tab" id="tab-firmware">
  <div class="card"><h2>Firmware laboratory</h2>
    <p class="muted">Signature scanning (SquashFS, JFFS2, UBI, CramFS, ext, uImage,
    ELF, device tree), archive filesystem inventory with interesting paths,
    extraction plans, QEMU emulation plans, and UART/JTAG notes.</p>
    <input type="file" id="fw-file">
    <button onclick="runFirmware()">Analyse firmware</button>
    <div class="grid"><div><label>QEMU architecture</label>
      <select id="fw-arch"><option>arm</option><option>mips</option>
      <option>mipsel</option><option>x86_64</option><option>ppc</option></select></div></div>
    <button class="ghost" onclick="firmwareQemu()">QEMU plan</button>
    <button class="ghost" onclick="firmwareTools()">Detect tools and hardware notes</button>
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
    <button onclick="runCryptoAdv()">Run</button>
    <div id="ca-out"></div></div>
</section>
<section class="tab" id="tab-mapping">
  <div class="card"><h2>MITRE ATT&amp;CK and CWE mapping</h2>
    <p class="muted">Map findings, Web Lab checklists and advanced playbooks to
    MITRE ATT&amp;CK techniques and CWE weaknesses with formal remediation.
    Writeups include this mapping automatically.</p>
    <label>Finding description</label>
    <textarea id="map-text" rows="3" placeholder="SQL injection in the login form"></textarea>
    <button onclick="runMapping()">Map finding</button>
    <div class="grid">
      <div><label>Checklist key</label><input id="map-checklist" placeholder="sqli"></div>
      <div><label>Playbook key</label><input id="map-playbook" placeholder="linux_privesc"></div>
    </div>
    <button class="ghost" onclick="mappingChecklist()">Map checklist</button>
    <button class="ghost" onclick="mappingPlaybook()">Map playbook</button>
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
    <button onclick="flashcardAdd()">Add card</button>
    <button class="ghost" onclick="flashcardSeed()">Seed technique deck</button>
    <button class="ghost" onclick="flashcardFromNotes()">Generate from notes</button>
    <button class="ghost" onclick="loadFlashcards()">Refresh due cards</button>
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
    <button onclick="snippetAdd()">Add snippet</button>
    <button class="ghost" onclick="snippetSeed()">Seed examples</button>
    <button class="ghost" onclick="loadSnippets()">List / search</button>
    <button class="ghost" onclick="snippetRender()">Render</button>
    <button class="ghost" onclick="snippetRun()">Run</button>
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
    <button onclick="runOcr()">Run OCR</button>
    <button class="ghost" onclick="ocrStatus()">Detect tesseract</button>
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
    <button onclick="intelConfig()">Save key (encrypted)</button>
    <button class="ghost" onclick="intelStatus()">Status</button>
    <button class="ghost" onclick="intelShodanHost()">Shodan host</button>
    <button class="ghost" onclick="intelShodanSearch()">Shodan search</button>
    <button class="ghost" onclick="intelCensysHost()">Censys host</button>
    <div id="intel-out"></div></div>
</section>

<section class="tab" id="tab-pcap">
  <div class="card"><h2>PCAP analyzer</h2>
    <p class="muted">Built-in PCAP and PCAPNG dissection: Ethernet, IP, TCP, UDP, DNS, HTTP and TLS SNI, with conversations, credentials, flags and transferred files. Analysis is in memory.</p>
    <input type="file" id="pcap-file">
    <button class="action" onclick="runPcap()">Analyze capture</button>
    <div id="pcap-out"></div></div>
</section>
<section class="tab" id="tab-revpwn">
  <div class="card"><h2>Reverse lab (ELF / PE)</h2>
    <p class="muted">Sections, imports, exports, symbols, protections and strings with offsets.</p>
    <input type="file" id="rev-file">
    <button class="action" onclick="runReverse()">Analyze binary</button>
    <button class="ghost" onclick="reverseTools()">Detect tools</button>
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
    <button class="action" onclick="runPwn()">Run</button>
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
    <button class="action" onclick="runCrawler()">Crawl</button>
    <div id="crawler-out"></div></div>
  <div class="card"><h2>API document analysis</h2>
    <label>OpenAPI or GraphQL introspection JSON</label><textarea id="api-doc" rows="7"></textarea>
    <button class="action" onclick="analyzeOpenapi()">Analyze OpenAPI</button>
    <button class="ghost" onclick="analyzeGraphql()">Analyze GraphQL</button>
    <button class="ghost" onclick="graphqlQuery()">Show introspection query</button>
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
    <button class="action" onclick="runPassword()">Run</button>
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
    <button class="action" onclick="runCryptoExtra()">Run</button>
    <div id="ce-out"></div></div>
</section>
<section class="tab" id="tab-cloud">
  <div class="card"><h2>Cloud and container audit (offline)</h2>
    <p class="muted">Static audit of a Dockerfile, Kubernetes YAML, Terraform or AWS policy JSON. Nothing leaves this machine.</p>
    <div class="grid"><div><label>Filename</label><input id="cloud-name" value="Dockerfile"></div></div>
    <label>Content</label><textarea id="cloud-text" rows="10"></textarea>
    <button class="action" onclick="runCloud()">Audit</button>
    <div id="cloud-out"></div></div>
</section>
<section class="tab" id="tab-ipa">
  <div class="card"><h2>IPA autopsy</h2>
    <p class="muted">Static iOS package analysis: Info.plist, entitlements, URL schemes, frameworks, Mach-O, URLs, secrets and findings.</p>
    <input type="file" id="ipa-file">
    <button class="action" onclick="runIpa()">Analyze IPA</button>
    <div id="ipa-out"></div></div>
</section>
<section class="tab" id="tab-reportsearch">
  <div class="card"><h2>Professional report</h2>
    <div class="grid">
      <div><label>Challenge id (optional)</label><input id="rep-ch"></div>
      <div><label>Title</label><input id="rep-title" value="Djn Phantom Security Report"></div>
    </div>
    <label>Findings JSON list (optional)</label><textarea id="rep-findings" rows="4"></textarea>
    <button class="action" onclick="downloadReport()">Download printable HTML report</button>
    <div id="rep-out"></div></div>
  <div class="card"><h2>Global search</h2>
    <p class="muted">Searches challenges, notes, masked loot, snippets and flashcards. Loot values are never shown in full.</p>
    <label>Query</label><input id="gs-q">
    <button class="action" onclick="runSearch()">Search</button>
    <div id="gs-out"></div></div>
  <div class="card"><h2>Encrypted backup</h2>
    <div class="grid">
      <div><label>Backup passphrase</label><input id="bk-pass" type="password"></div>
      <div><label>Backup file to restore</label><input type="file" id="bk-file"></div>
    </div>
    <label class="check"><input type="checkbox" id="bk-replace"> Replace existing records on restore</label>
    <button class="action" onclick="exportBackup()">Export encrypted backup</button>
    <button class="ghost" onclick="importBackup()">Restore backup</button>
    <button class="ghost" onclick="loadShortcuts()">Keyboard shortcuts</button>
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
<script>
const CSRF=document.querySelector('meta[name=csrf]').content;
let currentChallenge=null;
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function api(path,opts={}){opts.headers=Object.assign({'Content-Type':'application/json','X-Phantom-CSRF':CSRF},opts.headers||{});
  const r=await fetch(path,opts);const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d}
function show(el,obj){document.getElementById(el).innerHTML='<pre>'+esc(JSON.stringify(obj,null,2))+'</pre>'}
function fail(el,e){document.getElementById(el).innerHTML='<p class="err">'+esc(e.message)+'</p>'}
function cmdRow(c){return '<div class="cmd"><code>'+esc(c)+'</code><button class="ghost" onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent)">Copy</button></div>'}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('#tabs button').forEach(x=>x.classList.remove('active'));
  document.querySelectorAll('section.tab').forEach(x=>x.classList.remove('active'));
  b.classList.add('active');document.getElementById('tab-'+b.dataset.tab).classList.add('active');
  if(b.dataset.tab==='tools')loadTools();if(b.dataset.tab==='web')loadChecklists();
  if(b.dataset.tab==='challenges')loadChallenges();if(b.dataset.tab==='dashboard')loadStats();
  if(b.dataset.tab==='competition')loadCompetition();
  if(b.dataset.tab==='crack')loadCrack();if(b.dataset.tab==='playbooks')loadPlaybooks();
  if(b.dataset.tab==='training')loadTraining();if(b.dataset.tab==='guide')loadGuide();
  if(b.dataset.tab==='agents')loadAgents();if(b.dataset.tab==='recipes')loadRecipeEditor();
  if(b.dataset.tab==='flashcards')loadFlashcards();
  if(b.dataset.tab==='snippets')loadSnippets();});
function gotoTab(name){document.querySelector('#tabs button[data-tab="'+name+'"]').click()}
async function loadStats(){try{const d=await api('/api/stats');const s=d.stats;
  document.getElementById('stats').innerHTML=
   [['Challenges',s.challenges],['Solved',s.solved],['Points (solved)',s.points_solved],
    ['Flags recorded',s.flags],['Loot items',s.loot],['Notes',s.notes]]
   .map(x=>'<div class="card"><div class="stat">'+x[1]+'</div><div class="muted">'+x[0]+'</div></div>').join('');
  document.getElementById('security').innerHTML=
   'Encryption backend: <code>'+esc(d.vault.backend)+'</code> | Key source: <code>'+esc(d.vault.key_source)+
   '</code> | cryptography library: <code>'+(d.vault.cryptography_available?'available':'not installed (stdlib construction in use)')+
   '</code><br>File integrity: '+esc(d.integrity.message);
 }catch(e){fail('security',e)}}
async function loadChallenges(){try{const d=await api('/api/challenges');
  if(!d.challenges.length){document.getElementById('ch-list').innerHTML='No challenges yet. Create the first one above.';return}
  document.getElementById('ch-list').innerHTML='<table><tr><th>Name</th><th>Category</th><th>Points</th><th>Status</th><th>Target</th><th></th></tr>'+
   d.challenges.map(c=>'<tr><td>'+esc(c.name)+'</td><td>'+esc(c.category)+'</td><td>'+c.points+
   '</td><td><span class="pill">'+esc(c.status)+'</span></td><td>'+esc(c.target)+
   '</td><td><button class="ghost" onclick="openChallenge('+c.id+')">Open</button></td></tr>').join('')+'</table>';
 }catch(e){fail('ch-list',e)}}
async function addChallenge(){try{const d=await api('/api/challenges',{method:'POST',body:JSON.stringify({
  name:document.getElementById('ch-name').value,category:document.getElementById('ch-cat').value,
  points:document.getElementById('ch-points').value,target:document.getElementById('ch-target').value,
  flag_format:document.getElementById('ch-flagfmt').value})});
  document.getElementById('ch-msg').innerHTML='<p class="ok">Challenge created.</p>';
  loadChallenges();openChallenge(d.id);}catch(e){fail('ch-msg',e)}}
async function openChallenge(id){currentChallenge=id;try{const d=await api('/api/challenges/'+id);
  document.getElementById('ch-detail').style.display='block';
  document.getElementById('ch-detail-title').textContent=d.challenge.name;
  document.getElementById('ch-status').value=d.challenge.status;
  document.getElementById('writeup-link').href='/api/challenges/'+id+'/writeup';
  document.getElementById('pack-link').href='/api/challenges/'+id+'/pack';
  show('ch-detail-body',d);}catch(e){fail('ch-detail-body',e)}}
async function setStatus(){await api('/api/challenges/'+currentChallenge+'/status',{method:'POST',
  body:JSON.stringify({status:document.getElementById('ch-status').value})});openChallenge(currentChallenge);loadChallenges()}
async function addNote(){await api('/api/challenges/'+currentChallenge+'/notes',{method:'POST',
  body:JSON.stringify({body:document.getElementById('ch-note').value})});openChallenge(currentChallenge)}
async function addFlag(){const d=await api('/api/challenges/'+currentChallenge+'/flags',{method:'POST',
  body:JSON.stringify({flag:document.getElementById('ch-flag').value})});
  alert(d.duplicate?'This flag is already recorded.':'Flag recorded (encrypted at rest).');openChallenge(currentChallenge)}
async function addLoot(){await api('/api/challenges/'+currentChallenge+'/loot',{method:'POST',
  body:JSON.stringify({kind:document.getElementById('loot-kind').value,
  label:document.getElementById('loot-label').value,value:document.getElementById('loot-value').value})});
  openChallenge(currentChallenge)}
async function upload(path,inputId,outId,render){const f=document.getElementById(inputId).files[0];
  if(!f){fail(outId,new Error('Select a file first.'));return}
  document.getElementById(outId).innerHTML='<p class="muted">Analysing...</p>';
  try{const r=await fetch(path,{method:'POST',headers:{'X-Phantom-CSRF':CSRF,'X-Filename':f.name},
    body:await f.arrayBuffer()});const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);
    render(d)}catch(e){fail(outId,e)}}
function runTriage(){upload('/api/triage','triage-file','triage-out',d=>{const t=d.triage;
  document.getElementById('triage-out').innerHTML='<h3>'+esc(t.filename)+' - '+esc(t.type)+'</h3>'+
  '<p>Size '+t.size+' bytes | Entropy '+t.entropy+' | Suggested category <span class="pill">'+esc(t.suggested_category)+'</span></p>'+
  '<p>SHA-256 <code>'+esc(t.sha256)+'</code></p>'+
  (t.possible_flags.length?'<p class="ok">Possible flags: '+t.possible_flags.map(esc).join(', ')+'</p>':'')+
  '<h4>Next steps</h4><ul>'+t.next_steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ul><pre>'+esc(JSON.stringify(t,null,2))+'</pre>'})}
function runApk(){upload('/api/apk','apk-file','apk-out',d=>{const a=d.apk;const m=a.manifest||{};
  document.getElementById('apk-out').innerHTML='<h3>'+esc(a.filename)+' - '+esc(a.framework)+'</h3>'+
  '<p>Package <code>'+esc(m.package||'unknown')+'</code> | Files '+a.file_count+
  ' | DEX '+(a.dex_files.join(', ')||'none')+' | Architectures '+(a.architectures.join(', ')||'none')+'</p>'+
  '<h4>Findings</h4><ul>'+(a.findings.map(f=>'<li>['+esc(f.severity)+'] '+esc(f.title)+': '+esc(f.detail)+'</li>').join('')||'<li>None.</li>')+'</ul>'+
  '<h4>Permissions</h4><ul>'+((m.permissions||[]).map(p=>'<li><code>'+esc(p)+'</code></li>').join('')||'<li>None parsed.</li>')+'</ul>'+
  '<h4>Report (Markdown)</h4><pre>'+esc(d.report_markdown)+'</pre>'})}
async function runDecode(){try{show('decode-out',await api('/api/decode',{method:'POST',
  body:JSON.stringify({text:document.getElementById('decode-in').value})}))}catch(e){fail('decode-out',e)}}
async function runHash(){try{show('hash-out',await api('/api/hash-id',{method:'POST',
  body:JSON.stringify({hash:document.getElementById('hash-in').value})}))}catch(e){fail('hash-out',e)}}
async function runXor(){try{show('xor-out',await api('/api/xor',{method:'POST',
  body:JSON.stringify({data:document.getElementById('xor-in').value})}))}catch(e){fail('xor-out',e)}}
async function runJwt(){try{show('jwt-out',await api('/api/jwt',{method:'POST',
  body:JSON.stringify({token:document.getElementById('jwt-in').value})}))}catch(e){fail('jwt-out',e)}}
async function runRsa(){try{const g=id=>document.getElementById(id).value;
  show('rsa-out',await api('/api/rsa',{method:'POST',body:JSON.stringify(
  {n:g('rsa-n'),e:g('rsa-e'),c:g('rsa-c'),p:g('rsa-p'),q:g('rsa-q'),d:g('rsa-d')})}))}catch(e){fail('rsa-out',e)}}
async function runTarget(){try{const ports=document.getElementById('tg-ports').value.split(',').map(s=>s.trim()).filter(Boolean);
  const d=await api('/api/target',{method:'POST',body:JSON.stringify(
   {target:document.getElementById('tg-target').value,ports})});
  let h='<h3>Recon plan for '+esc(d.target)+'</h3>';
  d.recon.forEach(r=>{h+='<p><strong>'+esc(r.stage)+'</strong> <span class="muted">'+esc(r.note)+'</span></p>'+cmdRow(r.command)});
  d.playbooks.forEach(p=>{h+='<h3>Port '+p.port+' - '+esc(p.service)+'</h3><ul>'+
    p.checklist.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul>'+p.commands.map(cmdRow).join('')});
  document.getElementById('target-out').innerHTML=h;}catch(e){fail('target-out',e)}}
async function runShells(){try{const d=await api('/api/reverse-shells',{method:'POST',body:JSON.stringify(
  {lhost:document.getElementById('rs-host').value,lport:document.getElementById('rs-port').value})});
  document.getElementById('rs-out').innerHTML=d.shells.map(s=>'<p><strong>'+esc(s.name)+'</strong></p>'+cmdRow(s.command)).join('');
 }catch(e){fail('rs-out',e)}}
async function runFfuf(){try{const d=await api('/api/ffuf',{method:'POST',body:JSON.stringify(
  {url:document.getElementById('ffuf-url').value,wordlist:document.getElementById('ffuf-wl').value})});
  document.getElementById('ffuf-out').innerHTML=d.commands.map(c=>'<p><strong>'+esc(c.title)+'</strong></p>'+cmdRow(c.command)).join('');
 }catch(e){fail('ffuf-out',e)}}
async function loadChecklists(){try{const d=await api('/api/web-checklists');
  document.getElementById('web-checklists').innerHTML=Object.values(d.checklists).map(c=>
   '<div class="card"><h2>'+esc(c.title)+'</h2><ul>'+c.items.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul></div>').join('');
 }catch(e){fail('web-checklists',e)}}
async function loadTools(){try{const d=await api('/api/tools');
  document.getElementById('tools-out').innerHTML='<table><tr><th>Tool</th><th>Category</th><th>Status</th><th>Install</th></tr>'+
   d.tools.map(t=>'<tr><td><code>'+esc(t.name)+'</code></td><td>'+esc(t.category)+'</td><td>'+
   (t.installed?'<span class="ok">Installed</span> <span class="muted">'+esc(t.path)+'</span>':'<span class="bad">Missing</span>')+
   '</td><td>'+(t.install_command?'<code>'+esc(t.install_command)+'</code>':'')+'</td></tr>').join('')+'</table>';
 }catch(e){fail('tools-out',e)}}
async function setCompetition(){try{show('comp-out',await api('/api/competition',{method:'POST',
  body:JSON.stringify({name:document.getElementById('comp-name').value,
  ends_at:document.getElementById('comp-ends').value})}))}catch(e){fail('comp-out',e)}}
async function loadCompetition(){try{const d=await api('/api/competition');
  let h='<p>Competition: <strong>'+esc(d.name||'(not set)')+'</strong>';
  if(d.seconds_remaining!==null&&d.seconds_remaining!==undefined){
    const s=Math.max(0,d.seconds_remaining);
    h+=' | Remaining: '+Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m '+s%60+'s'+(d.ended?' (ended)':'');}
  h+=' | Points available: '+d.points_available+'</p><h3>Priority queue</h3>';
  h+='<table><tr><th>Challenge</th><th>Category</th><th>Points</th><th>Status</th><th>Priority</th></tr>'+
   d.priority_queue.map(c=>'<tr><td>'+esc(c.name)+'</td><td>'+esc(c.category)+'</td><td>'+c.points+
   '</td><td>'+esc(c.status)+'</td><td>'+c.priority+'</td></tr>').join('')+'</table>';
  document.getElementById('comp-out').innerHTML=h;}catch(e){fail('comp-out',e)}}
async function ctfdConfig(){try{show('ctfd-out',await api('/api/ctfd/config',{method:'POST',
  body:JSON.stringify({base_url:document.getElementById('ctfd-url').value,
  token:document.getElementById('ctfd-token').value})}));
  document.getElementById('ctfd-token').value='';}catch(e){fail('ctfd-out',e)}}
async function ctfdImport(){try{show('ctfd-out',await api('/api/ctfd/import',{method:'POST',
  body:JSON.stringify({details:true})}))}catch(e){fail('ctfd-out',e)}}
async function ctfdScoreboard(){try{show('ctfd-out',await api('/api/ctfd/scoreboard'))}catch(e){fail('ctfd-out',e)}}
async function ctfdSubmit(){try{show('ch-extra',await api(
  '/api/challenges/'+currentChallenge+'/ctfd-submit',{method:'POST',
  body:JSON.stringify({flag:document.getElementById('ch-flag').value})}));
  openChallenge(currentChallenge)}catch(e){fail('ch-extra',e)}}
async function challengeSimilar(){try{show('ch-extra',
  await api('/api/challenges/'+currentChallenge+'/similar'))}catch(e){fail('ch-extra',e)}}
async function importPack(){const f=document.getElementById('pack-file').files[0];
  if(!f){fail('pack-out',new Error('Select a pack file first.'));return}
  try{const pack=JSON.parse(await f.text());
   show('pack-out',await api('/api/packs/import',{method:'POST',body:JSON.stringify(
    {pack,passphrase:document.getElementById('pack-pass').value})}));}
  catch(e){fail('pack-out',e)}}
async function runSimilar(){try{show('similar-out',await api('/api/similar',{method:'POST',
  body:JSON.stringify({query:document.getElementById('similar-q').value,
  sha256:document.getElementById('similar-sha').value})}))}catch(e){fail('similar-out',e)}}
async function runTerminal(){try{const d=await api('/api/terminal/run',{method:'POST',
  body:JSON.stringify({command:document.getElementById('term-cmd').value,
  confirm:document.getElementById('term-confirm').checked,
  challenge_id:document.getElementById('term-ch').value||null,
  timeout:document.getElementById('term-timeout').value})});
  document.getElementById('term-out').innerHTML='<p>Exit code: '+esc(d.returncode)+
   (d.timed_out?' (timed out)':'')+(d.flags_found.length?
   ' | <span class="ok">Flags found: '+d.flags_found.map(esc).join(', ')+'</span>':'')+
   '</p><pre>'+esc(d.output)+'</pre>';}catch(e){fail('term-out',e)}}
async function sandboxCommand(){try{show('sb-out',await api('/api/sandbox/command',{method:'POST',
  body:JSON.stringify({path:document.getElementById('sb-path').value,
  confirm:document.getElementById('sb-confirm').checked,
  confirm_root:document.getElementById('sb-root').checked})}))}catch(e){fail('sb-out',e)}}
async function sandboxRun(){try{show('sb-out',await api('/api/sandbox/run',{method:'POST',
  body:JSON.stringify({path:document.getElementById('sb-path').value,
  confirm:document.getElementById('sb-confirm').checked,
  confirm_root:document.getElementById('sb-root').checked})}))}catch(e){fail('sb-out',e)}}
async function fileB64(id){const f=document.getElementById(id).files[0];
  if(!f)throw new Error('Select a file first.');
  const buf=new Uint8Array(await f.arrayBuffer());let s='';
  for(let i=0;i<buf.length;i+=32768)s+=String.fromCharCode.apply(null,buf.subarray(i,i+32768));
  return btoa(s)}
async function hexDump(){try{const d=await api('/api/hex/dump',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a'),length:8192})});
  document.getElementById('hex-out').innerHTML='<p>Size '+d.size+' | SHA-256 <code>'+esc(d.sha256)+'</code></p><pre>'+
   d.rows.map(r=>r.offset.toString(16).padStart(8,'0')+'  '+r.hex.padEnd(47)+'  '+r.ascii).join('\n')+'</pre>';
 }catch(e){fail('hex-out',e)}}
async function hexEntropy(){try{const d=await api('/api/hex/entropy',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a')})});
  document.getElementById('hex-out').innerHTML='<p>Overall entropy: '+d.overall+
   ' bits/byte</p><pre>'+esc(d.ascii_chart)+'\n'+esc(JSON.stringify(d.blocks))+'</pre>';
 }catch(e){fail('hex-out',e)}}
async function hexDiff(){try{show('hex-out',await api('/api/hex/diff',{method:'POST',
  body:JSON.stringify({a:await fileB64('hex-a'),b:await fileB64('hex-b')})}))}catch(e){fail('hex-out',e)}}
async function hexEdit(){try{const d=await api('/api/hex/edit',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a'),edits:[{
   offset:Number(document.getElementById('hex-offset').value),
   hex:document.getElementById('hex-bytes').value}]})});
  const a=document.createElement('a');
  a.href='data:application/octet-stream;base64,'+d.data_base64;
  a.download='edited-copy.bin';a.click();
  show('hex-out',{size:d.size,edits_applied:d.edits_applied,
   sha256_before:d.sha256_before,sha256_after:d.sha256_after});}catch(e){fail('hex-out',e)}}
async function crackCreate(){try{await api('/api/crack/jobs',{method:'POST',
  body:JSON.stringify({hash:document.getElementById('crack-hash').value,
  tool:document.getElementById('crack-tool').value,
  format:document.getElementById('crack-format').value,
  wordlist:document.getElementById('crack-wl').value,
  challenge_id:document.getElementById('crack-ch').value||null})});
  loadCrack()}catch(e){fail('crack-out',e)}}
async function loadCrack(){try{const d=await api('/api/crack/jobs');
  let h='<p class="muted">john: '+(d.crackers.john.installed?'installed':'missing')+
   ' | hashcat: '+(d.crackers.hashcat.installed?'installed':'missing')+'</p>';
  h+='<table><tr><th>Job</th><th>Tool</th><th>Status</th><th>Cracked</th><th></th></tr>'+
   d.jobs.map(j=>'<tr><td>#'+j.id+'</td><td>'+esc(j.tool)+'</td><td>'+esc(j.status)+
   '</td><td>'+esc(j.cracked||'')+'</td><td><button class="ghost" onclick="crackRun('+j.id+
   ')">Run (confirm)</button></td></tr>').join('')+'</table>';
  document.getElementById('crack-out').innerHTML=h;}catch(e){fail('crack-out',e)}}
async function crackRun(id){if(!confirm('Run this cracking job on this machine?'))return;
  try{show('crack-out',await api('/api/crack/jobs/'+id+'/run',{method:'POST',
   body:JSON.stringify({confirm:true})}));}catch(e){fail('crack-out',e)}}
async function loadPlaybooks(){try{const d=await api('/api/playbooks');
  document.getElementById('pb-list').innerHTML=d.playbooks.map(p=>
   '<button class="ghost" style="margin:.2rem" onclick="openPlaybook(\''+p.key+'\')">'+
   esc(p.title)+'</button>').join('');}catch(e){fail('pb-list',e)}}
async function openPlaybook(key){try{const t=document.getElementById('pb-target').value;
  const d=await api('/api/playbooks/'+key+(t?'?target='+encodeURIComponent(t):''));
  document.getElementById('pb-out').innerHTML='<h3>'+esc(d.title)+'</h3><ul>'+
   d.items.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul>'+d.commands.map(cmdRow).join('');
 }catch(e){fail('pb-out',e)}}
async function oobStart(){try{show('oob-out',await api('/api/oob/start',{method:'POST',
  body:JSON.stringify({host:document.getElementById('oob-host').value,
  port:document.getElementById('oob-port').value,
  allow_remote:document.getElementById('oob-remote').checked})}))}catch(e){fail('oob-out',e)}}
async function oobStatus(){try{show('oob-out',await api('/api/oob/status'))}catch(e){fail('oob-out',e)}}
async function oobStop(){try{show('oob-out',await api('/api/oob/stop',{method:'POST',body:'{}'}))}catch(e){fail('oob-out',e)}}

/* v0.3.0 modules */
function val(id){return document.getElementById(id).value}
function checked(id){return document.getElementById(id).checked}
async function setMode(mode){try{const d=await api('/api/mode',{method:'POST',
  body:JSON.stringify({mode})});applyMode(d)}catch(e){alert(e.message)}}
function applyMode(d){document.body.classList.toggle('pro',d.mode==='pro');
  document.getElementById('ui-mode').value=d.mode}
async function loadMode(){try{applyMode(await api('/api/mode'))}catch(e){}}
async function loadGuide(){try{const d=await api('/api/mode');
  let h='<h3>Guided steps</h3>'+Object.entries(d.guided_steps).map(([k,steps])=>
   '<p><strong>'+esc(k)+'</strong></p><ol>'+steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ol>').join('');
  h+='<h3>Glossary</h3><table>'+Object.entries(d.glossary).map(([k,v])=>
   '<tr><td><strong>'+esc(k)+'</strong></td><td>'+esc(v)+'</td></tr>').join('')+'</table>';
  document.getElementById('guide-out').innerHTML=h}catch(e){fail('guide-out',e)}}
async function teamStart(){try{show('team-out',await api('/api/team/start',{method:'POST',
  body:JSON.stringify({passphrase:val('team-pass'),host:val('team-host'),
  port:val('team-port'),allow_remote:checked('team-remote')})}))}catch(e){fail('team-out',e)}}
async function teamSync(){try{show('team-out',await api('/api/team/sync',{method:'POST',
  body:JSON.stringify({base_url:val('team-url'),passphrase:val('team-pass'),
  member:val('team-member')})}))}catch(e){fail('team-out',e)}}
async function teamStatus(){try{show('team-out',await api('/api/team/status'))}catch(e){fail('team-out',e)}}
async function teamStop(){try{show('team-out',await api('/api/team/stop',{method:'POST',body:'{}'}))}catch(e){fail('team-out',e)}}
async function loadTraining(){try{const d=await api('/api/training');const p=d.progress;
  let h='<p>XP: <strong>'+p.xp+'</strong> | Solved '+p.solved+'/'+p.total+
   ' | Badges: '+esc(p.badges.join(', ')||'none')+
   ' | Daily: '+esc(p.daily.title)+' ('+esc(p.daily.date)+')</p>';
  h+='<p class="muted">Skill tree: '+p.skill_tree.map(n=>esc(n.title)+
   ' ('+n.solved_in_category+(n.unlocked?', unlocked':', locked')+')').join(' · ')+'</p>';
  h+=d.challenges.map(c=>'<div class="card"><strong>'+esc(c.title)+'</strong> '+
   '<span class="pill">'+esc(c.category)+' · level '+c.level+' · '+c.xp+' XP</span> '+
   (c.solved?'<span class="ok">Solved</span>':'')+
   '<p>'+esc(c.prompt)+'</p><p class="muted guide">Hint: '+esc(c.hint)+'</p>'+
   '<input id="tr-'+c.key+'" placeholder="phantom{...}">'+
   '<button class="action" onclick="trainingSubmit(\''+c.key+'\')">Submit flag</button></div>').join('');
  document.getElementById('training-out').innerHTML=h}catch(e){fail('training-out',e)}}
async function trainingSubmit(key){try{const d=await api('/api/training/submit',{method:'POST',
  body:JSON.stringify({key,flag:val('tr-'+key)})});
  alert(d.correct?('Correct. XP awarded: '+d.xp_awarded):'Incorrect flag.');
  loadTraining()}catch(e){alert(e.message)}}
async function apkDynTools(){try{show('dyn-out',await api('/api/apk-dynamic/tools'))}catch(e){fail('dyn-out',e)}}
async function apkDyn(){try{const d=await api('/api/apk-dynamic/templates',{method:'POST',
  body:JSON.stringify({apk_path:val('dyn-apk'),package:val('dyn-pkg')})});
  let h='<h3>Commands</h3>'+Object.entries(d.commands).map(([k,v])=>
   '<p class="muted">'+esc(k)+'</p>'+cmdRow(v)).join('');
  h+='<h3>Repack plan</h3>'+d.repack.steps.map(s=>'<p>'+esc(s.step)+'</p>'+cmdRow(s.command)).join('');
  h+='<p class="err">'+esc(d.repack.warning)+'</p>';
  h+='<h3>Frida scripts</h3>'+Object.entries(d.frida_scripts).map(([k,v])=>
   '<p class="muted">'+esc(k)+'</p><pre>'+esc(v)+'</pre>').join('');
  h+='<h3>Network security config</h3><pre>'+esc(d.network_config)+'</pre>';
  document.getElementById('dyn-out').innerHTML=h}catch(e){fail('dyn-out',e)}}
async function apkPatch(){try{const d=await api('/api/apk-dynamic/patch-manifest',{method:'POST',
  body:JSON.stringify({manifest:val('dyn-manifest'),debuggable:checked('dyn-debug'),
  cleartext:checked('dyn-clear')})});
  document.getElementById('dyn-patch-out').innerHTML='<pre>'+esc(d.patched)+'</pre>'}
 catch(e){fail('dyn-patch-out',e)}}
async function httpSend(){try{let headers={};try{headers=JSON.parse(val('http-headers')||'{}')}
  catch(e){throw new Error('Headers must be a JSON object.')}
  show('http-out',await api('/api/http/send',{method:'POST',body:JSON.stringify({
  method:val('http-method'),url:val('http-url'),headers,body:val('http-body'),
  confirm:checked('http-confirm'),challenge_id:val('http-ch')||null})}))}
 catch(e){fail('http-out',e)}}
async function httpHistory(){try{show('http-out',await api('/api/http/history'))}catch(e){fail('http-out',e)}}
async function httpCompare(){try{show('http-cmp-out',await api('/api/http/compare',{method:'POST',
  body:JSON.stringify({first:val('http-first'),second:val('http-second')})}))}
 catch(e){fail('http-cmp-out',e)}}
async function httpHar(){try{show('http-cmp-out',await api('/api/http/har',{method:'POST',
  body:JSON.stringify({har:val('http-har')})}))}catch(e){fail('http-cmp-out',e)}}
async function runOsint(){try{const d=await api('/api/osint',{method:'POST',
  body:JSON.stringify({kind:val('osint-kind'),target:val('osint-target')})});
  if(d.results){document.getElementById('osint-out').innerHTML=d.results.map(r=>
   '<p>'+esc(r.query||r.site||r.label||'')+'<br><a style="color:var(--toxic)" target="_blank" rel="noopener" href="'+
   esc(r.url)+'">'+esc(r.url)+'</a></p>').join('')}else show('osint-out',d)}
 catch(e){fail('osint-out',e)}}
async function osintExif(){try{const f=document.getElementById('osint-file').files[0];
  if(!f)throw new Error('Select a JPEG photo first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  buf.forEach(b=>bin+=String.fromCharCode(b));
  show('osint-out',await api('/api/osint/exif',{method:'POST',
  body:JSON.stringify({data:btoa(bin)})}))}catch(e){fail('osint-out',e)}}
async function aiConfig(){try{show('hint-out',await api('/api/hints/config',{method:'POST',
  body:JSON.stringify({api_key:val('ai-key'),endpoint:val('ai-endpoint'),
  model:val('ai-model')})}))}catch(e){fail('hint-out',e)}}
async function getHint(){try{const d=await api('/api/hints',{method:'POST',
  body:JSON.stringify({category:val('hint-cat'),level:val('hint-level'),
  context:val('hint-context'),include_context:checked('hint-consent')})});
  document.getElementById('hint-out').innerHTML='<p><span class="pill">'+esc(d.source)+
  ' · level '+d.level+'</span></p><p>'+esc(d.hint)+'</p>'}catch(e){fail('hint-out',e)}}
async function pluginVerify(){try{show('pl-out',await api('/api/plugins/verify',{method:'POST',
  body:JSON.stringify({path:val('pl-path'),hmac_key:val('pl-key')})}))}catch(e){fail('pl-out',e)}}
async function pluginRun(){try{let payload={};try{payload=JSON.parse(val('pl-payload')||'{}')}
  catch(e){throw new Error('Payload must be JSON.')}
  show('pl-out',await api('/api/plugins/run',{method:'POST',body:JSON.stringify({
  path:val('pl-path'),hmac_key:val('pl-key'),payload,confirm:checked('pl-confirm')})}))}
 catch(e){fail('pl-out',e)}}
async function runNetmap(){try{const d=await api('/api/netmap',{method:'POST',
  body:JSON.stringify({xml:val('nm-xml')})});
  document.getElementById('nm-out').innerHTML=d.svg+
  '<pre>'+esc(JSON.stringify(d.network,null,2))+'</pre>'}catch(e){fail('nm-out',e)}}
/* Drag-and-drop recipe editor (JSON view stays in sync) */
let recipeChain=[{op:'base64_decode',arg:''},{op:'extract_flags',arg:''}];
let recipeOps=[];
function recipeSyncJson(){document.getElementById('rc-steps').value=
  JSON.stringify(recipeChain)}
function recipeSyncFromJson(){try{recipeChain=JSON.parse(val('rc-steps'))
  .map(s=>typeof s==='string'?{op:s,arg:''}:{op:s.op,arg:s.arg||''});
  renderRecipeChain()}catch(e){fail('rc-out',new Error('Steps must be a JSON list.'))}}
function renderRecipeChain(){const box=document.getElementById('rc-chain');
  if(!box)return;
  box.innerHTML=recipeChain.length?recipeChain.map((s,i)=>
   '<div class="recipe-step" draggable="true" data-index="'+i+'">'+
   '<span class="muted">'+(i+1)+'.</span><strong>'+esc(s.op)+'</strong>'+
   '<input placeholder="argument (if required)" value="'+esc(s.arg)+
   '" onchange="recipeChain['+i+'].arg=this.value;recipeSyncJson()">'+
   '<button class="ghost" onclick="recipeRemove('+i+')">Remove</button></div>').join('')
   :'<span class="muted">No steps. Add operations from the palette.</span>';
  box.querySelectorAll('.recipe-step').forEach(el=>{
    el.addEventListener('dragstart',e=>{el.classList.add('dragging');
      e.dataTransfer.setData('text/plain',el.dataset.index)});
    el.addEventListener('dragend',()=>el.classList.remove('dragging'));
    el.addEventListener('dragover',e=>e.preventDefault());
    el.addEventListener('drop',e=>{e.preventDefault();
      const from=Number(e.dataTransfer.getData('text/plain'));
      const to=Number(el.dataset.index);
      if(from===to)return;
      const moved=recipeChain.splice(from,1)[0];
      recipeChain.splice(to,0,moved);renderRecipeChain()});});
  recipeSyncJson()}
function recipeAdd(op){recipeChain.push({op,arg:''});renderRecipeChain()}
function recipeRemove(i){recipeChain.splice(i,1);renderRecipeChain()}
async function loadRecipeEditor(){try{const d=await api('/api/recipes');
  recipeOps=d.operations;
  document.getElementById('rc-palette').innerHTML=recipeOps.map(o=>
   '<button class="ghost" title="'+esc(o.label)+'" onclick="recipeAdd(\''+o.key+
   '\')">'+esc(o.key)+'</button>').join('');
  renderRecipeChain()}catch(e){fail('rc-out',e)}}
function recipeSteps(){return recipeChain}
async function recipeRun(){try{show('rc-out',await api('/api/recipes/run',{method:'POST',
  body:JSON.stringify({steps:recipeSteps(),input:val('rc-input')})}))}catch(e){fail('rc-out',e)}}
async function recipeSave(){try{show('rc-out',await api('/api/recipes/save',{method:'POST',
  body:JSON.stringify({name:val('rc-name'),steps:recipeSteps()})}))}catch(e){fail('rc-out',e)}}
async function recipeList(){try{show('rc-out',await api('/api/recipes'))}catch(e){fail('rc-out',e)}}
async function recipeExport(){try{show('rc-out',await api('/api/recipes/export',{method:'POST',
  body:JSON.stringify({name:val('rc-name')})}))}catch(e){fail('rc-out',e)}}

/* v1.0.0 modules */
async function loadAgents(){try{const d=await api('/api/agents/specialists');
  document.getElementById('ag-list').innerHTML=d.specialists.map(s=>
   '<label class="check"><input type="checkbox" class="ag-spec" value="'+s.key+
   '" checked> '+esc(s.title)+'</label>').join('')+
   '<p class="muted">Provider: '+(d.configured?'configured (AI panel)':
   'not configured (offline panel)')+'</p>'}catch(e){fail('ag-list',e)}}
async function runAgents(){try{
  const specialists=[...document.querySelectorAll('.ag-spec:checked')].map(x=>x.value);
  const d=await api('/api/agents/run',{method:'POST',body:JSON.stringify({
   challenge_id:val('ag-ch')||null,context:val('ag-context'),specialists,
   consent:checked('ag-consent')})});
  let h='<p>Source: <span class="pill">'+esc(d.source)+'</span> Confirmed '+
   d.summary.confirmed+' | Leads '+d.summary.lead+' | False positives '+
   d.summary['false-positive']+'</p><p class="muted">'+esc(d.note)+'</p>';
  h+='<table><tr><th>Specialist</th><th>Finding</th><th>Classification</th>'+
   '<th>Critic reason</th><th>Proposed action (approval required)</th></tr>'+
   d.findings.map(f=>'<tr><td>'+esc(f.specialist)+'</td><td><strong>'+
   esc(f.title)+'</strong><br><span class="muted">'+esc(f.detail)+
   '</span></td><td><span class="pill">'+esc(f.classification)+
   '</span></td><td>'+esc(f.critic_reason)+'</td><td>'+
   esc(f.proposed_action)+'</td></tr>').join('')+'</table>';
  document.getElementById('ag-out').innerHTML=h}catch(e){fail('ag-out',e)}}
async function loadGraph(){try{const d=await api('/api/attack-graph',{method:'POST',
  body:JSON.stringify({challenge_id:val('gr-ch'),xml:val('gr-xml')})});
  document.getElementById('gr-out').innerHTML=d.svg;
  document.querySelectorAll('#gr-out .graph-node').forEach(n=>n.onclick=()=>{
   document.getElementById('gr-detail').innerHTML='<strong>'+
   esc(n.dataset.label)+'</strong> ('+esc(n.dataset.kind)+') '+
   esc(n.dataset.detail||'')});
 }catch(e){fail('gr-out',e)}}
function downloadGraph(format){const id=val('gr-ch');
  if(!id){fail('gr-detail',new Error('Enter a challenge id first.'));return}
  window.location='/api/challenges/'+id+'/attack-graph?format='+format}
function credServices(){return val('cr-services').split(',').map(s=>s.trim()).filter(Boolean)}
async function credPlan(){try{const d=await api('/api/cred-reuse/plan',{method:'POST',
  body:JSON.stringify({challenge_id:val('cr-ch'),services:credServices(),
  max_attempts:val('cr-max'),delay_seconds:val('cr-delay')})});
  const p=d.plan;
  document.getElementById('cr-out').innerHTML='<p class="err">'+esc(p.warning)+
   '</p><p>'+p.attempt_count+' attempt(s), estimated '+p.estimated_seconds+
   's at '+p.delay_seconds+'s delay.</p>'+p.attempts.map(a=>
   '<p class="muted">'+esc(a.service)+' · '+esc(a.username)+
   (a.executable_via_gate?' · via safe gate':' · template only')+'</p>'+
   cmdRow(a.display_command)).join('')}catch(e){fail('cr-out',e)}}
async function credRun(){try{show('cr-out',await api('/api/cred-reuse/run',{method:'POST',
  body:JSON.stringify({challenge_id:val('cr-ch'),services:credServices(),
  confirm:checked('cr-confirm'),max_attempts:val('cr-max'),
  delay_seconds:val('cr-delay')})}))}catch(e){fail('cr-out',e)}}
async function credAttempts(){try{show('cr-out',await api(
  '/api/cred-reuse/attempts?challenge_id='+encodeURIComponent(val('cr-ch'))))}
 catch(e){fail('cr-out',e)}}
async function credGenerate(){try{show('cr-gen-out',await api('/api/cred-reuse/generate',
  {method:'POST',body:JSON.stringify({
  names:val('cr-names').split('\n').filter(Boolean),
  words:val('cr-words').split('\n').filter(Boolean)})}))}
 catch(e){fail('cr-gen-out',e)}}
async function apkDeepPlan(){try{const d=await api('/api/apk-deep/plan',{method:'POST',
  body:JSON.stringify({apk_path:val('ad-apk'),package:val('ad-pkg'),
  avd:val('ad-avd'),serial:val('ad-serial')})});
  let h='<h3>Emulator and device orchestration</h3>';
  h+=d.emulator.steps.map((s,i)=>'<p>'+esc(s.step)+
   (s.warning?' <span class="err">'+esc(s.warning)+'</span>':'')+'</p>'+
   cmdRow(s.command)+(s.argv?
   '<label class="check"><input type="checkbox" id="ad-confirm-'+i+'"> Confirm this step</label>'+
   '<button class="ghost" onclick="apkDeepRun('+i+')">Run through safe gate</button>':'')).join('');
  window._apkDeepSteps=d.emulator.steps;
  h+='<h3>Application data extraction</h3><p class="muted">'+esc(d.data.note)+'</p>'+
   d.data.steps.map(s=>'<p>'+esc(s.step)+'</p>'+cmdRow(s.command)).join('');
  h+='<h3>Frida memory strings</h3><p class="muted">'+esc(d.memory.note)+'</p>'+
   d.memory.commands.map(cmdRow).join('')+'<pre>'+esc(d.memory.script)+'</pre>';
  document.getElementById('ad-out').innerHTML=h}catch(e){fail('ad-out',e)}}
async function apkDeepRun(i){try{const step=window._apkDeepSteps[i];
  show('ad-out',await api('/api/apk-deep/run',{method:'POST',body:JSON.stringify({
  argv:step.argv,confirm:checked('ad-confirm-'+i),
  challenge_id:val('ad-ch')||null})}))}catch(e){fail('ad-out',e)}}
async function apkDeepParse(){try{show('ad-parse-out',await api('/api/apk-deep/parse',
  {method:'POST',body:JSON.stringify({kind:val('ad-kind'),text:val('ad-text'),
  package:val('ad-pkg')})}))}catch(e){fail('ad-parse-out',e)}}
loadMode();

/* Ctrl+K command palette */
const paletteItems=[];
document.querySelectorAll('#tabs button').forEach(b=>paletteItems.push(
  {label:'Module: '+b.textContent,action:()=>gotoTab(b.dataset.tab)}));
fetch('/api/tools').then(r=>r.json()).then(d=>d.tools.forEach(t=>paletteItems.push(
  {label:'Tool: '+t.name+' ('+t.category+')',action:()=>gotoTab('tools')}))).catch(()=>{});
fetch('/api/web-checklists').then(r=>r.json()).then(d=>Object.values(d.checklists)
  .forEach(c=>paletteItems.push({label:'Web checklist: '+c.title,action:()=>gotoTab('web')}))).catch(()=>{});
fetch('/api/playbooks').then(r=>r.json()).then(d=>d.playbooks.forEach(p=>paletteItems.push(
  {label:'Playbook: '+p.title,action:()=>{gotoTab('playbooks');openPlaybook(p.key)}}))).catch(()=>{});
function renderPalette(q){const items=paletteItems.filter(i=>
  i.label.toLowerCase().includes(q.toLowerCase())).slice(0,12);
  document.getElementById('palette-items').innerHTML=items.map((i,n)=>
   '<div class="palette-item'+(n===0?' sel':'')+'" data-n="'+n+'">'+esc(i.label)+'</div>').join('');
  document.querySelectorAll('.palette-item').forEach((el,n)=>el.onclick=()=>{
   document.getElementById('palette').classList.remove('open');items[n].action()});}
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();
    const p=document.getElementById('palette');p.classList.toggle('open');
    if(p.classList.contains('open')){const inp=document.getElementById('palette-input');
      inp.value='';renderPalette('');inp.focus();}}
  if(e.key==='Escape')document.getElementById('palette').classList.remove('open');});
document.getElementById('palette-input').addEventListener('input',e=>renderPalette(e.target.value));
document.getElementById('palette').addEventListener('click',e=>{
  if(e.target.id==='palette')e.target.classList.remove('open')});
loadStats();

/* v1.1.0 modules */
function runStego(){upload('/api/stego','stego-file','stego-out',d=>{
  document.getElementById('stego-out').innerHTML=(d.spectrogram_svg||'')+
  '<pre>'+esc(JSON.stringify(d.stego,null,2))+'</pre>'+
  (d.commands||[]).map(c=>cmdRow(c.command||c)).join('')})}
async function stegoTools(){try{show('stego-out',await api('/api/stego/tools'))}catch(e){fail('stego-out',e)}}
async function forensicsTools(){try{show('fo-out',await api('/api/forensics/tools'))}catch(e){fail('fo-out',e)}}
async function forensicsCommands(){try{show('fo-out',await api('/api/forensics/commands',
  {method:'POST',body:JSON.stringify({image:val('fo-image'),rules:val('fo-rules'),
  target:val('fo-target')})}))}catch(e){fail('fo-out',e)}}
async function forensicsParse(){try{show('fo-out',await api('/api/forensics/parse',
  {method:'POST',body:JSON.stringify({kind:val('fo-kind'),text:val('fo-text')})}))}catch(e){fail('fo-out',e)}}
async function forensicsIocs(){try{show('fo-out',await api('/api/forensics/iocs',
  {method:'POST',body:JSON.stringify({text:val('fo-text')})}))}catch(e){fail('fo-out',e)}}
async function forensicsTimeline(){try{const d=await api('/api/forensics/timeline',
  {method:'POST',body:JSON.stringify({sources:[{name:'pasted',format:'text',
  content:val('fo-text')}]})});
  document.getElementById('fo-out').innerHTML='<pre>'+esc(d.markdown)+'</pre>'}
  catch(e){fail('fo-out',e)}}
function runFirmware(){upload('/api/firmware','fw-file','fw-out',
  d=>show('fw-out',d.firmware))}
async function firmwareQemu(){try{show('fw-out',await api('/api/firmware/qemu',
  {method:'POST',body:JSON.stringify({arch:val('fw-arch')})}))}catch(e){fail('fw-out',e)}}
async function firmwareTools(){try{show('fw-out',await api('/api/firmware/tools'))}catch(e){fail('fw-out',e)}}
async function runCryptoAdv(){try{let list=[];try{list=JSON.parse(val('ca-list')||'[]')}
  catch(e){throw new Error('Pairs/moduli must be a JSON list.')}
  const action=val('ca-action');
  show('ca-out',await api('/api/crypto-adv',{method:'POST',body:JSON.stringify({
  action,n:val('ca-n'),e:val('ca-e'),c:val('ca-c'),c1:val('ca-c'),c2:val('ca-c2'),
  a:val('ca-a'),b:val('ca-b'),pairs:list,moduli:list,
  plaintext:val('ca-plain'),algo:val('ca-algo'),hash:val('ca-hash'),
  original_len:val('ca-origlen'),append:val('ca-append'),
  secret_len:val('ca-secretlen')?Number(val('ca-secretlen')):null})}))}
  catch(e){fail('ca-out',e)}}
async function runMapping(){try{const d=await api('/api/mapping/finding',
  {method:'POST',body:JSON.stringify({text:val('map-text')})});
  document.getElementById('map-out').innerHTML='<pre>'+esc(d.markdown)+'</pre>'}
  catch(e){fail('map-out',e)}}
async function mappingChecklist(){try{show('map-out',await api('/api/mapping/checklist',
  {method:'POST',body:JSON.stringify({key:val('map-checklist')})}))}catch(e){fail('map-out',e)}}
async function mappingPlaybook(){try{show('map-out',await api('/api/mapping/playbook',
  {method:'POST',body:JSON.stringify({key:val('map-playbook')})}))}catch(e){fail('map-out',e)}}
async function loadFlashcards(){try{const d=await api('/api/flashcards');
  document.getElementById('fc-out').innerHTML=
  '<p>Total '+d.stats.total+' | Due '+d.stats.due+' | Mature '+d.stats.mature+'</p>'+
  (d.due.length?d.due.map(c=>'<div class="card"><strong>'+esc(c.front)+'</strong>'+
  '<details><summary>Show answer</summary><p>'+esc(c.back)+'</p></details>'+
  [0,1,2,3,4,5].map(g=>'<button class="ghost" onclick="flashcardReview('+
  c.id+','+g+')">'+g+'</button>').join(' ')+'</div>').join('')
  :'<p class="muted">No cards due.</p>')}catch(e){fail('fc-out',e)}}
async function flashcardReview(id,grade){try{await api('/api/flashcards/review',
  {method:'POST',body:JSON.stringify({id,grade})});loadFlashcards()}catch(e){fail('fc-out',e)}}
async function flashcardAdd(){try{await api('/api/flashcards/add',{method:'POST',
  body:JSON.stringify({front:val('fc-front'),back:val('fc-back'),
  tags:val('fc-tags')})});loadFlashcards()}catch(e){fail('fc-out',e)}}
async function flashcardSeed(){try{show('fc-out',await api('/api/flashcards/generate',
  {method:'POST',body:'{}'}));}catch(e){fail('fc-out',e)}}
async function flashcardFromNotes(){try{show('fc-out',await api('/api/flashcards/generate',
  {method:'POST',body:JSON.stringify({challenge_id:val('fc-ch')})}))}catch(e){fail('fc-out',e)}}
async function loadSnippets(){try{const q=val('sn-q');
  const d=await api('/api/snippets'+(q?'?q='+encodeURIComponent(q):''));
  document.getElementById('sn-out').innerHTML=d.snippets.length?
  d.snippets.map(s=>'<div class="card"><strong>'+esc(s.name)+'</strong> '+
  '<span class="pill">'+esc(s.language)+'</span><pre>'+esc(s.body)+'</pre></div>').join('')
  :'<p class="muted">No snippets yet. Seed the examples or add one.</p>'}
  catch(e){fail('sn-out',e)}}
async function snippetAdd(){try{await api('/api/snippets/add',{method:'POST',
  body:JSON.stringify({name:val('sn-name'),body:val('sn-body'),
  language:val('sn-lang'),tags:val('sn-tags')})});loadSnippets()}catch(e){fail('sn-out',e)}}
async function snippetSeed(){try{await api('/api/snippets/seed',
  {method:'POST',body:'{}'});loadSnippets()}catch(e){fail('sn-out',e)}}
function snippetVars(){return JSON.parse(val('sn-vars')||'{}')}
async function snippetRender(){try{show('sn-out',await api('/api/snippets/render',
  {method:'POST',body:JSON.stringify({name:val('sn-name'),
  variables:snippetVars()})}))}catch(e){fail('sn-out',e)}}
async function snippetRun(){try{show('sn-out',await api('/api/snippets/run',
  {method:'POST',body:JSON.stringify({name:val('sn-name'),
  variables:snippetVars(),confirm:checked('sn-confirm')})}))}catch(e){fail('sn-out',e)}}
async function ocrStatus(){try{show('ocr-out',await api('/api/ocr/status'))}catch(e){fail('ocr-out',e)}}
async function runOcr(){try{const f=document.getElementById('ocr-file').files[0];
  if(!f)throw new Error('Select an image first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  for(let i=0;i<buf.length;i+=8192){bin+=String.fromCharCode.apply(null,
  buf.subarray(i,i+8192))}
  show('ocr-out',await api('/api/ocr',{method:'POST',body:JSON.stringify({
  data:btoa(bin),filename:f.name,confirm:checked('ocr-confirm'),
  language:val('ocr-lang')})}))}catch(e){fail('ocr-out',e)}}
async function intelStatus(){try{show('intel-out',await api('/api/intel/status'))}catch(e){fail('intel-out',e)}}
async function intelConfig(){try{show('intel-out',await api('/api/intel/config',
  {method:'POST',body:JSON.stringify({provider:val('intel-provider'),
  api_key:val('intel-key'),api_id:val('intel-id')})}));
  document.getElementById('intel-key').value=''}catch(e){fail('intel-out',e)}}
async function intelShodanHost(){try{show('intel-out',await api('/api/intel/shodan-host',
  {method:'POST',body:JSON.stringify({ip:val('intel-ip'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}
async function intelShodanSearch(){try{show('intel-out',await api('/api/intel/shodan-search',
  {method:'POST',body:JSON.stringify({query:val('intel-query'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}
async function intelCensysHost(){try{show('intel-out',await api('/api/intel/censys-host',
  {method:'POST',body:JSON.stringify({ip:val('intel-ip'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}

/* v1.2.0 modules */
function runPcap(){upload('/api/pcap','pcap-file','pcap-out',d=>{
  document.getElementById('pcap-out').innerHTML='<pre>'+esc(d.summary_markdown)+'</pre><pre>'+esc(JSON.stringify(d.pcap,null,2))+'</pre>'})}
function runReverse(){upload('/api/reverse','rev-file','rev-out',d=>show('rev-out',d))}
async function reverseTools(){try{show('rev-out',await api('/api/reverse/tools'))}catch(e){fail('rev-out',e)}}
async function runPwn(){try{const a=val('pwn-action');const body={action:a,arch:val('pwn-arch'),
  length:val('pwn-length'),offset:val('pwn-length'),value:val('pwn-value'),
  leak:val('pwn-value'),symbol:val('pwn-symbol'),hex:val('pwn-hex')};
  show('pwn-out',await api('/api/pwn',{method:'POST',body:JSON.stringify(body)}))}catch(e){fail('pwn-out',e)}}
async function runCrawler(){try{let auth=null;const h=val('cr-auth');
  if(h){const i=h.indexOf(':');auth={};auth[h.slice(0,i).trim()]=h.slice(i+1).trim()}
  show('crawler-out',await api('/api/crawler',{method:'POST',body:JSON.stringify({
  url:val('cr-url'),confirm:checked('cr-confirm'),depth:val('cr-depth'),
  pages:val('cr-pages'),auth_headers:auth})}))}catch(e){fail('crawler-out',e)}}
async function analyzeOpenapi(){try{show('api-doc-out',await api('/api/crawler/openapi',
  {method:'POST',body:JSON.stringify({document:val('api-doc')})}))}catch(e){fail('api-doc-out',e)}}
async function analyzeGraphql(){try{show('api-doc-out',await api('/api/crawler/graphql',
  {method:'POST',body:JSON.stringify({document:val('api-doc')})}))}catch(e){fail('api-doc-out',e)}}
async function graphqlQuery(){try{show('api-doc-out',await api('/api/crawler/graphql',
  {method:'POST',body:'{}'}))}catch(e){fail('api-doc-out',e)}}
async function runPassword(){try{show('pw-out',await api('/api/password',{method:'POST',
  body:JSON.stringify({action:val('pw-action'),password:val('pw-password'),
  words:val('pw-words'),limit:val('pw-count'),count:val('pw-count')})}));
  document.getElementById('pw-password').value=''}catch(e){fail('pw-out',e)}}
async function runCryptoExtra(){try{const a=val('ce-action');
  show('ce-out',await api('/api/crypto-extra',{method:'POST',body:JSON.stringify({
  action:a,outputs:val('ce-input'),states:val('ce-input'),samples:val('ce-input'),
  count:val('ce-count'),secret:val('ce-count')})}))}catch(e){fail('ce-out',e)}}
async function runCloud(){try{show('cloud-out',await api('/api/cloud-audit',{method:'POST',
  body:JSON.stringify({filename:val('cloud-name'),text:val('cloud-text')})}))}catch(e){fail('cloud-out',e)}}
function runIpa(){upload('/api/ipa','ipa-file','ipa-out',d=>{
  document.getElementById('ipa-out').innerHTML='<pre>'+esc(d.report_markdown)+'</pre><pre>'+esc(JSON.stringify(d.ipa,null,2))+'</pre>'})}
async function downloadReport(){try{let findings=null;
  if(val('rep-findings').trim())findings=JSON.parse(val('rep-findings'));
  const d=await api('/api/report',{method:'POST',body:JSON.stringify({
  challenge_id:val('rep-ch')||null,title:val('rep-title'),findings,redact:true})});
  const blob=new Blob([d.html],{type:'text/html'});const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download='phantom-report.html';a.click();
  URL.revokeObjectURL(a.href);
  document.getElementById('rep-out').innerHTML='<p class="ok">Report downloaded. Open it in a browser and print to PDF.</p>'}
 catch(e){fail('rep-out',e)}}
async function runSearch(){try{show('gs-out',await api('/api/search',{method:'POST',
  body:JSON.stringify({query:val('gs-q')})}))}catch(e){fail('gs-out',e)}}
async function exportBackup(){try{const d=await api('/api/backup/export',{method:'POST',
  body:JSON.stringify({passphrase:val('bk-pass')})});
  const bytes=Uint8Array.from(atob(d.backup_base64),c=>c.charCodeAt(0));
  const blob=new Blob([bytes],{type:'application/octet-stream'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download='djn-phantom-backup.bin';a.click();URL.revokeObjectURL(a.href);
  document.getElementById('bk-out').innerHTML='<p class="ok">Encrypted backup downloaded ('+d.size+' bytes).</p>'}
 catch(e){fail('bk-out',e)}}
async function importBackup(){try{const f=document.getElementById('bk-file').files[0];
  if(!f)throw new Error('Select a backup file first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  for(let i=0;i<buf.length;i+=8192){bin+=String.fromCharCode.apply(null,buf.subarray(i,i+8192))}
  show('bk-out',await api('/api/backup/import',{method:'POST',body:JSON.stringify({
  data:btoa(bin),passphrase:val('bk-pass'),replace:checked('bk-replace')})}))}
 catch(e){fail('bk-out',e)}}
async function loadShortcuts(){try{const d=await api('/api/shortcuts');
  document.getElementById('bk-out').innerHTML='<table><tr><th>Shortcut</th><th>Action</th></tr>'+
  d.shortcuts.map(s=>'<tr><td><code>'+esc(s.keys||s.shortcut||'')+'</code></td><td>'+
  esc(s.action||s.description||'')+'</td></tr>').join('')+'</table>'}
 catch(e){fail('bk-out',e)}}
document.addEventListener('keydown',e=>{
  const tag=(e.target.tagName||'').toLowerCase();
  const editing=tag==='input'||tag==='textarea'||tag==='select';
  if((e.ctrlKey||e.metaKey)&&e.key==='/'){e.preventDefault();gotoTab('reportsearch');loadShortcuts()}
  if((e.ctrlKey||e.metaKey)&&e.shiftKey&&e.key.toLowerCase()==='f'){
    e.preventDefault();gotoTab('reportsearch');document.getElementById('gs-q').focus()}
  if(e.key==='/'&&!editing){e.preventDefault();gotoTab('reportsearch');
    document.getElementById('gs-q').focus()}
  if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){
    if(document.activeElement.id==='ch-note'){e.preventDefault();addNote()}
    else if(document.activeElement.id==='sn-body'){e.preventDefault();snippetAdd()}}
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'){
    if(document.activeElement.id==='ch-note'){e.preventDefault();addNote()}
    else if(document.activeElement.id==='sn-body'){e.preventDefault();snippetAdd()}}
  if(e.altKey&&!editing){
    const nav={c:'challenges',l:'challenges',r:'reportsearch',b:'reportsearch'};
    const dest=nav[e.key.toLowerCase()];
    if(dest){e.preventDefault();gotoTab(dest);
      if(e.key.toLowerCase()==='r')document.getElementById('rep-title').focus();
      if(e.key.toLowerCase()==='b')document.getElementById('bk-pass').focus()}}
  if(e.altKey&&/^[1-9]$/.test(e.key)&&!editing){
    const tabs=[...document.querySelectorAll('#tabs button')];
    const target=tabs[Number(e.key)-1];if(target){e.preventDefault();target.click()}}});
</script>
</body>
</html>
"""
