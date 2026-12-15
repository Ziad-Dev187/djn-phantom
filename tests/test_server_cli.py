import base64
import http.client
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom.cli import main as cli_main
from djn_phantom.db import Store
from djn_phantom.server import (_host_allowed, _token_matches,
                                create_server)
from djn_phantom.vault import Vault


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        vault = Vault.from_passphrase("pw", b"salt-salt-salt-1", iterations=1000)
        self.store = Store(Path(self.tmp.name) / "phantom.db", vault=vault)
        self.server = create_server(self.store, port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.store.close()
        self.tmp.cleanup()

    def _request(self, path, data=None, headers=None, raw=None):
        body = raw
        hdrs = dict(headers or {})
        if data is not None:
            body = json.dumps(data).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs,
                                     method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def test_auth_csrf_and_api_flow(self):
        # Unauthenticated page request is rejected with the login notice.
        status, body, _ = self._request("/")
        self.assertEqual(status, 401)
        self.assertIn(b"Djn Phantom", body)

        auth = {"X-Phantom-Token": self.server.session_token}
        status, body, _ = self._request("/", headers=auth)
        self.assertEqual(status, 200)
        self.assertIn(b"APK Autopsy", body)
        self.assertIn(b'dir="ltr"', body)

        # POST without CSRF/token is rejected.
        status, _, _ = self._request("/api/decode", data={"text": "aGVsbG8="})
        self.assertEqual(status, 401)

        # Authenticated API flow.
        status, body, _ = self._request(
            "/api/decode", data={"text": base64.b64encode(b"flag{via_api}").decode()},
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["result"], "flag{via_api}")

        status, body, _ = self._request(
            "/api/challenges", data={"name": "API Box", "category": "web",
                                     "flag_format": r"HTB\{[^}]+\}"}, headers=auth)
        self.assertEqual(status, 201)
        cid = json.loads(body)["id"]
        status, body, _ = self._request(f"/api/challenges/{cid}/flags",
                                        data={"flag": "HTB{api_flag}"}, headers=auth)
        self.assertEqual(status, 201)
        self.assertFalse(json.loads(body)["duplicate"])

        # Raw upload triage (in-memory only).
        status, body, _ = self._request(
            "/api/triage", raw=b"\x89PNG\r\n\x1a\n" + b"flag{uploaded}",
            headers={**auth, "X-Filename": "../../evil.png"})
        self.assertEqual(status, 200)
        triage = json.loads(body)["triage"]
        self.assertEqual(triage["filename"], "evil.png")  # traversal stripped
        self.assertIn("flag{uploaded}", triage["possible_flags"])

        status, body, _ = self._request("/api/tools", headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["tools"])

    def test_host_header_allows_ipv6_loopback(self):
        for host in ("127.0.0.1", "127.0.0.1:8765", "localhost",
                     "localhost:8765", "[::1]", "[::1]:8765"):
            self.assertTrue(_host_allowed(host), host)
        for host in ("", "example.com", "example.com:8765",
                     "127.0.0.1.evil.com", "127.0.0.1@evil.com",
                     "[::2]:8765", "0.0.0.0:8765"):
            self.assertFalse(_host_allowed(host), host)
        # End to end: a bracketed IPv6 Host reaches the login page
        # instead of a 403.
        status, _body, _headers = self._request(
            "/", headers={"Host": f"[::1]:{self.port}"})
        self.assertEqual(status, 401)
        status, _body, _headers = self._request(
            "/", headers={"Host": "evil.example.com"})
        self.assertEqual(status, 403)

    def test_token_comparison_is_uniform(self):
        self.assertTrue(_token_matches("abc", "abc"))
        self.assertFalse(_token_matches("abd", "abc"))
        self.assertFalse(_token_matches("", "abc"))
        self.assertFalse(_token_matches(None, "abc"))
        self.assertFalse(_token_matches("abc", ""))
        # Non-ASCII input must not raise.
        self.assertFalse(_token_matches("tökén", "abc"))
        status, _body, _headers = self._request(
            "/", headers={"X-Phantom-Token": "wrong-token"})
        self.assertEqual(status, 401)
        status, _body, _headers = self._request(
            "/?token=wrong-token")
        self.assertEqual(status, 401)

    def test_negative_content_length_is_rejected(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.putrequest("POST", "/api/challenges", skip_host=True,
                        skip_accept_encoding=True)
        conn.putheader("Host", f"127.0.0.1:{self.port}")
        conn.putheader("X-Phantom-Token", self.server.session_token)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "-1")
        conn.endheaders()
        response = conn.getresponse()
        body = response.read()
        conn.close()
        self.assertEqual(response.status, 400)
        self.assertIn(b"Content-Length", body)

    def test_internal_error_does_not_leak_exception_text(self):
        auth = {"X-Phantom-Token": self.server.session_token}
        status, body, _headers = self._request(
            "/api/terminal/run", data={"command": 123, "confirm": True},
            headers=auth)
        self.assertEqual(status, 500)
        self.assertEqual(json.loads(body), {"error": "Internal error."})
        self.assertNotIn(b"AttributeError", body)

    def test_csp_has_no_unsafe_inline_and_static_assets_load(self):
        status, body, headers = self._request("/")
        self.assertEqual(status, 401)
        csp = headers.get("Content-Security-Policy") or ""
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn(b"/static/login.css", body)

        auth = {"X-Phantom-Token": self.server.session_token}
        status, body, headers = self._request("/", headers=auth)
        self.assertEqual(status, 200)
        csp = headers.get("Content-Security-Policy") or ""
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn(b"/static/app.js", body)
        self.assertIn(b"/static/app.css", body)
        self.assertNotIn(b"onclick=", body)
        self.assertNotIn(b"onchange=", body)

        status, body, headers = self._request("/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type") or "")
        self.assertNotIn(b"unsafe-inline", body)
        self.assertIn(b"data-action", body)

        status, _body, _headers = self._request("/static/server.py")
        self.assertEqual(status, 404)
        status, _body, _headers = self._request(
            "/static/%2e%2e%2fserver.py")
        self.assertEqual(status, 404)


class CliTests(unittest.TestCase):
    def test_cli_challenge_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "phantom.db")
            self.assertEqual(cli_main(["--db", db, "challenge", "add", "CLI Box",
                                       "--category", "web", "--points", "10"]), 0)
            self.assertEqual(cli_main(["--db", db, "challenge", "list"]), 0)
            self.assertEqual(cli_main(["--db", db, "challenge", "flag", "1",
                                       "flag{cli}"]), 0)
            out = Path(tmp) / "writeup.md"
            self.assertEqual(cli_main(["--db", db, "challenge", "writeup", "1",
                                       "--out", str(out)]), 0)
            self.assertIn("CLI Box", out.read_text())

    def test_cli_decode_and_target_errors(self):
        self.assertEqual(cli_main(["decode", "aGVsbG8="]), 0)
        self.assertEqual(cli_main(["target", "10.0.0.1;id"]), 2)


if __name__ == "__main__":
    unittest.main()
