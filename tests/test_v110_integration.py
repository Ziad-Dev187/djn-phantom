"""v1.1.0 integration tests: server surface, CLI smoke, writeup mapping."""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from djn_phantom.cli import main as cli_main
from djn_phantom.db import Store
from djn_phantom.server import create_server
from djn_phantom.writeup import generate_writeup


class TestV110Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "phantom.db")
        self.server = create_server(self.store, port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor())

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.store.close()
        self.tmp.cleanup()

    def _login(self):
        try:
            self.opener.open(
                f"http://127.0.0.1:{self.port}/?token={self.server.session_token}")
        except Exception:
            pass

    def test_unauthenticated_401_and_tabs_after_login(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(ctx.exception.code, 401)
        self._login()
        html = self.opener.open(f"http://127.0.0.1:{self.port}/").read().decode()
        for tab in ("stego", "forensics", "firmware", "cryptoadv", "mapping",
                    "flashcards", "snippets", "ocr", "intel"):
            self.assertIn(f'id="tab-{tab}"', html)
        self.assertIn("v1.1.0", html)

    def test_v110_endpoints(self):
        self._login()
        for path in ("/api/flashcards", "/api/snippets", "/api/ocr/status",
                     "/api/intel/status", "/api/stego/tools",
                     "/api/forensics/tools", "/api/firmware/tools",
                     "/api/mapping/checklists"):
            with self.opener.open(f"http://127.0.0.1:{self.port}{path}") as resp:
                self.assertEqual(resp.status, 200, path)
                json.loads(resp.read())
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/crypto-adv",
            data=json.dumps({"action": "ecb-lab"}).encode(),
            headers={"Content-Type": "application/json",
                     "X-Phantom-CSRF": self.server.csrf_token})
        payload = json.loads(self.opener.open(request).read())
        self.assertEqual(payload["decrypted_profile"]["role"], "admin")

    def test_writeup_includes_mapping(self):
        cid = self.store.add_challenge("Login bypass", category="web")
        self.store.add_note(cid, "SQL injection in the login form confirmed.")
        writeup = generate_writeup(self.store, cid)
        self.assertIn("MITRE ATT&CK and CWE mapping", writeup)
        self.assertIn("CWE-89", writeup)

    def test_cli_smoke(self):
        db = str(Path(self.tmp.name) / "cli.db")
        self.assertEqual(cli_main(["--db", db, "flashcards", "seed"]), 0)
        self.assertEqual(cli_main(["--db", db, "flashcards", "stats"]), 0)
        self.assertEqual(cli_main(["--db", db, "snippets", "seed"]), 0)
        self.assertEqual(cli_main(["--db", db, "intel", "status"]), 0)
        self.assertEqual(cli_main(["crypto-adv", "cbc-lab"]), 0)
        self.assertEqual(cli_main(["mapping", "checklist", "sqli"]), 0)
        self.assertEqual(cli_main(["forensics", "tools"]), 0)


if __name__ == "__main__":
    unittest.main()
