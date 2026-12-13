"""Tests for competition, packs, terminal and playbook modules. All local; CTFd is a mock server."""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom import competition, crack, ctfd, hexlab, memory, packs, runner
from djn_phantom.db import Store
from djn_phantom.oob import OOBListener, payloads
from djn_phantom.playbooks import ADVANCED_PLAYBOOKS, get_playbook, list_playbooks
from djn_phantom.server import create_server


def make_store(tmp):
    return Store(Path(tmp) / "phantom.db")


class MockCTFd:
    def __enter__(self):
        outer = self
        self.seen_auth = None
        self.submissions = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, payload):
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.seen_auth = self.headers.get("Authorization")
                if self.path == "/api/v1/challenges":
                    self._json({"success": True, "data": [
                        {"id": 1, "name": "Warmup Web", "category": "web",
                         "value": 100, "solved_by_me": False},
                        {"id": 2, "name": "RSA Baby", "category": "crypto",
                         "value": 200, "solved_by_me": True}]})
                elif self.path == "/api/v1/challenges/1":
                    self._json({"success": True, "data": {
                        "id": 1, "name": "Warmup Web", "category": "web",
                        "value": 100, "description": "Find the flag.",
                        "tags": [{"value": "jwt"}]}})
                elif self.path == "/api/v1/scoreboard":
                    self._json({"success": True, "data": [
                        {"pos": 1, "name": "team-a", "score": 500}]})
                else:
                    self.send_response(404); self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
                outer.submissions.append(payload)
                correct = payload.get("submission") == "flag{correct}"
                self._json({"success": True, "data": {
                    "status": "correct" if correct else "incorrect",
                    "message": "Correct" if correct else "Incorrect"}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TestCTFd(unittest.TestCase):
    def test_import_scoreboard_submit_and_encrypted_token(self):
        with tempfile.TemporaryDirectory() as tmp, MockCTFd() as mock:
            store = make_store(tmp)
            base = f"http://127.0.0.1:{mock.port}"
            ctfd.configure(store, base, "secret-token-123")
            raw = Path(tmp, "phantom.db").read_bytes()
            self.assertNotIn(b"secret-token-123", raw)
            client = ctfd.client_from_store(store)
            result = ctfd.import_challenges(store, client, fetch_details=True)
            self.assertEqual(result["created"], 2)
            self.assertEqual(mock.seen_auth, "Token secret-token-123")
            again = ctfd.import_challenges(store, client)
            self.assertEqual(again["updated"], 2)
            self.assertEqual(client.scoreboard()[0]["name"], "team-a")
            challenges = store.list_challenges()
            web = [c for c in challenges if c["external_id"] == "1"][0]
            self.assertEqual(web["tags"], "jwt")
            out = ctfd.submit_and_record(store, client, web["id"], "flag{correct}")
            self.assertEqual(out["ctfd"]["status"], "correct")
            self.assertEqual(store.get_challenge(web["id"])["status"], "solved")
            self.assertEqual(mock.submissions[0]["challenge_id"], 1)
            store.close()

    def test_bad_url_rejected(self):
        with self.assertRaises(ValueError):
            ctfd.CTFdClient("ftp://example.org", "token")
        with self.assertRaises(ValueError):
            ctfd.CTFdClient("https://user:pass@example.org", "token")


class TestCompetition(unittest.TestCase):
    def test_countdown_and_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            store.add_challenge("Low", points=10)
            store.add_challenge("High", points=500, status="in_progress")
            store.add_challenge("Done", points=999, status="solved")
            ends = datetime.now(timezone.utc) + timedelta(hours=2)
            result = competition.set_competition(store, "Test CTF", ends.isoformat())
            self.assertGreater(result["seconds_remaining"], 7000)
            self.assertEqual(result["priority_queue"][0]["name"], "High")
            self.assertEqual(result["points_available"], 510)
            store.close()


class TestPacks(unittest.TestCase):
    def test_plain_and_encrypted_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            cid = store.add_challenge("Pack Me", category="web", points=50, tags="jwt")
            store.add_note(cid, "JWT alg none worked.")
            store.add_flag_attempt(cid, "flag{packed}")
            pack = packs.export_pack(store, cid, include_flags=True)
            new_id = packs.import_pack(store, pack)
            self.assertNotEqual(new_id, cid)
            self.assertEqual(store.list_flags(new_id)[0]["flag"], "flag{packed}")
            self.assertTrue(any("JWT" in n["body"] for n in store.list_notes(new_id)))

            enc = packs.export_pack(store, cid, include_flags=True,
                                    passphrase="correct horse")
            self.assertNotIn("flag{packed}", json.dumps(enc))
            with self.assertRaises(ValueError):
                packs.import_pack(store, enc, passphrase="wrong")
            enc_id = packs.import_pack(store, enc, passphrase="correct horse")
            self.assertEqual(store.get_challenge(enc_id)["name"], "Pack Me")
            store.close()

    def test_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            evil = {"format": "djn-phantom-pack", "version": 1, "encrypted": False,
                    "payload": {"challenge": {"name": "../../etc/passwd"}}}
            with self.assertRaises(ValueError):
                packs.import_pack(store, evil)
            store.close()


class TestRunner(unittest.TestCase):
    def test_allowlist_and_confirmation(self):
        with self.assertRaises(ValueError):
            runner.run_allowlisted(["file", "/etc/hosts"], confirm=False)
        with self.assertRaises(ValueError):
            runner.validate_argv(["bash", "-c", "id"])
        with self.assertRaises(ValueError):
            runner.validate_argv(["curl", "-o", "/tmp/x", "http://127.0.0.1"])
        with self.assertRaises(ValueError):
            runner.validate_argv(["nmap", "-oN", "out.txt", "127.0.0.1"])

    def test_run_and_flag_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            cid = store.add_challenge("Local", flag_format=r"flag\{[^}]+\}")
            target = Path(tmp) / "flag{runner_works}.txt"
            target.write_text("hello")
            result = runner.run_allowlisted(
                ["file", str(target)], confirm=True, store=store, challenge_id=cid)
            self.assertEqual(result["returncode"], 0)
            self.assertIn("flag{runner_works}", result["flags_found"])
            events = [t["event"] for t in store.list_timeline(cid)]
            self.assertIn("command_run", events)
            store.close()

    def test_sandbox_command_and_root_refusal(self):
        built = None
        try:
            built = runner.build_sandbox_command("/bin/true", confirm=True, euid=1000)
        except ValueError as exc:
            self.assertIn("No sandbox engine", str(exc))
        if built:
            self.assertIn(built["engine"], ("bubblewrap", "firejail"))
            self.assertTrue(built["warnings"])
        with self.assertRaises(ValueError):
            runner.build_sandbox_command("/bin/true", confirm=True, euid=0)
        with self.assertRaises(ValueError):
            runner.build_sandbox_command("/bin/true", confirm=False, euid=1000)


class TestHexLab(unittest.TestCase):
    def test_dump_edit_diff_entropy(self):
        data = b"MZ" + bytes(range(64))
        dump = hexlab.hexdump(data)
        self.assertEqual(dump["rows"][0]["hex"].split()[:2], ["4d", "5a"])
        edited = hexlab.apply_edits(data, [{"offset": 0, "hex": "7f45"}])
        self.assertNotEqual(edited["sha256_before"], edited["sha256_after"])
        with self.assertRaises(ValueError):
            hexlab.apply_edits(data, [{"offset": 9999, "hex": "00"}])
        diff = hexlab.binary_diff(b"abcdef", b"abXdefY")
        self.assertFalse(diff["identical"])
        self.assertEqual(diff["ranges"][0]["start"], 2)
        profile = hexlab.entropy_profile(os.urandom(4096))
        self.assertGreater(profile["overall"], 7.0)
        self.assertTrue(profile["ascii_chart"])


class TestCrack(unittest.TestCase):
    def test_job_lifecycle_with_fake_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            cid = store.add_challenge("Hashes")
            md5_hello = "5d41402abc4b2a76b9719d911017c592"
            job_id = crack.create_job(store, md5_hello, tool="john",
                                      hash_format="raw-md5", challenge_id=cid)
            self.assertEqual(crack.get_job(store, job_id)["status"], "pending")
            raw = Path(tmp, "phantom.db").read_bytes()
            self.assertNotIn(md5_hello.encode(), raw)

            def fake_runner(argv, confirm=False, timeout=0):
                assert confirm
                return {"returncode": 0,
                        "output": f"{md5_hello}:hello\n1 password hash cracked"}

            job = crack.run_job(store, job_id, confirm=True, runner=fake_runner)
            self.assertEqual(job["status"], "done")
            self.assertEqual(job["cracked"], "hello")
            loot = store.list_loot(cid)
            self.assertTrue(any(item["value"] == "hello" for item in loot))
            store.close()

    def test_missing_tool_marks_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            job_id = crack.create_job(store, "abc123", tool="hashcat",
                                      hash_format="0")
            def missing(argv, confirm=False, timeout=0):
                raise ValueError("Tool 'hashcat' is not installed on this system.")
            job = crack.run_job(store, job_id, confirm=True, runner=missing)
            self.assertEqual(job["status"], "failed")
            with self.assertRaises(ValueError):
                crack.run_job(store, job_id, confirm=False, runner=missing)
            store.close()

    def test_detect_and_parse(self):
        detected = crack.detect_crackers()
        self.assertIn("john", detected)
        self.assertEqual(crack.parse_cracked("h:pw", "h"), "pw")
        self.assertEqual(crack.parse_cracked("user:h:pw:1", "h"), "pw")


class TestMemoryAndPlaybooks(unittest.TestCase):
    def test_similar_by_tags_notes_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            a = store.add_challenge("JWT One", category="web", tags="jwt,auth")
            store.add_note(a, "JWT alg none bypass with empty signature.")
            store.add_fingerprint(a, "a" * 64, "app.apk")
            b = store.add_challenge("JWT Two", category="web", tags="jwt")
            store.add_note(b, "Another JWT token issue.")
            results = memory.similar(store, challenge_id=b)
            self.assertEqual(results[0]["id"], a)
            by_fp = memory.similar(store, sha256="a" * 64)
            self.assertEqual(by_fp[0]["id"], a)
            self.assertIn("identical file fingerprint", by_fp[0]["reasons"])
            store.close()

    def test_playbooks(self):
        keys = {p["key"] for p in list_playbooks()}
        for expected in ("linux_privesc", "windows_privesc", "pivoting",
                         "active_directory", "adcs", "wireless",
                         "cloud_containers", "forensics_stego", "reverse_pwn"):
            self.assertIn(expected, keys)
        pb = get_playbook("pivoting", "10.10.10.3")
        self.assertTrue(any("10.10.10.3" in c for c in pb["commands"]))
        self.assertEqual(len(ADVANCED_PLAYBOOKS), 9)


class TestOOB(unittest.TestCase):
    def test_listener_captures_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            listener = OOBListener(store=store)
            status = listener.start()
            try:
                with urllib.request.urlopen(
                        status["base_url"] + "/ssrf?from=lab", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                self.assertEqual(len(listener.hits), 1)
                self.assertEqual(listener.hits[0]["params"]["from"], "lab")
                rows = store.conn.execute("SELECT COUNT(*) FROM oob_hits").fetchone()
                self.assertEqual(rows[0], 1)
                templates = payloads(status["base_url"])
                self.assertTrue(any("XXE" in t["name"] for t in templates))
            finally:
                listener.stop()
                store.close()

    def test_remote_bind_refused_without_optin(self):
        with self.assertRaises(ValueError):
            OOBListener(host="0.0.0.0")


class TestServerV020(unittest.TestCase):
    def test_new_endpoints_and_palette(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            server = create_server(store, port=0)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(base + "/api/competition", timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                def call(path, payload=None, method=None):
                    data = json.dumps(payload).encode() if payload is not None else None
                    req = urllib.request.Request(
                        base + path, data=data,
                        method=method or ("POST" if data else "GET"),
                        headers={"X-Phantom-Token": server.session_token,
                                 "Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"{}")

                status, page = None, None
                req = urllib.request.Request(
                    base + "/", headers={"X-Phantom-Token": server.session_token})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = resp.status
                    page = resp.read().decode()
                self.assertEqual(status, 200)
                self.assertIn("palette", page)
                self.assertIn("Competition", page)
                self.assertIn("OOB Listener", page)

                _, comp = call("/api/competition")
                self.assertIn("priority_queue", comp)
                _, pb = call("/api/playbooks/adcs?target=10.10.10.3")
                self.assertIn("certipy", " ".join(pb["commands"]))
                _, term = call("/api/terminal/run",
                               {"command": "file /etc/hosts", "confirm": True})
                self.assertEqual(term["returncode"], 0)
                with self.assertRaises(urllib.error.HTTPError):
                    call("/api/terminal/run",
                         {"command": "bash -c id", "confirm": True})
                _, job = call("/api/crack/jobs",
                              {"hash": "5d41402abc4b2a76b9719d911017c592"})
                self.assertEqual(job["job"]["status"], "pending")
                _, oob = call("/api/oob/start", {"port": 0})
                self.assertTrue(oob["running"])
                call("/api/oob/stop", {})
            finally:
                if server.oob_listener is not None:
                    server.oob_listener.stop()
                server.shutdown()
                server.server_close()
                store.close()


if __name__ == "__main__":
    unittest.main()
