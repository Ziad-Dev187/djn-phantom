import json
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom import __version__
from djn_phantom.cli import main as cli_main
from djn_phantom.db import Store
from djn_phantom.server import create_server
from djn_phantom.vault import Vault


def _pcap_http():
    payload = b"GET /flag HTTP/1.1\r\nHost: example.test\r\n\r\n"
    tcp = struct.pack("!HHIIHHHH", 12345, 80, 1, 0, 5 << 12, 8192, 0, 0)
    ip_len = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0, 64, 6, 0,
                     bytes([10, 0, 0, 2]), bytes([10, 0, 0, 3]))
    frame = b"\x00" * 12 + struct.pack("!H", 0x0800) + ip + tcp + payload
    return (struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)


class V120IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        vault = Vault.from_passphrase("pw", b"salt-salt-salt-1", iterations=1000)
        self.store = Store(Path(self.tmp.name) / "phantom.db", vault=vault)
        self.server = create_server(self.store, port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"
        self.auth = {"X-Phantom-Token": self.server.session_token}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.store.close()
        self.tmp.cleanup()

    def _request(self, path, data=None, raw=None, headers=None):
        body = raw
        hdrs = dict(self.auth)
        hdrs.update(headers or {})
        if data is not None:
            body = json.dumps(data).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs,
                                     method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_version_tabs_and_endpoints(self):
        self.assertEqual(__version__, "1.2.0")
        status, body = self._request("/")
        self.assertEqual(status, 200)
        for label in (b"PCAP Analyzer", b"Reverse / Pwn", b"Web Crawler",
                      b"Password / Crypto Extra", b"Cloud Audit",
                      b"IPA Autopsy", b"Report / Search / Backup"):
            self.assertIn(label, body)
        status, body = self._request("/api/pcap", raw=_pcap_http(),
                                     headers={"X-Filename": "x.pcap"})
        self.assertEqual(status, 200)
        self.assertIn("example.test", body.decode())
        for path, payload in (
                ("/api/pwn", {"action": "cyclic", "length": 12}),
                ("/api/password", {"action": "analyze", "password": "Password1!"}),
                ("/api/crypto-extra", {"action": "ecc", "secret": 7}),
                ("/api/cloud-audit", {"filename": "Dockerfile",
                                       "text": "FROM ubuntu\nUSER root\n"}),
                ("/api/search", {"query": "nothing-here"})):
            status, _ = self._request(path, data=payload)
            self.assertEqual(status, 200, path)
        status, body = self._request("/api/shortcuts")
        self.assertEqual(status, 200)
        self.assertIn("Ctrl+K", body.decode())
        status, body = self._request("/api/report")
        self.assertEqual(status, 200)
        self.assertIn(b"<html", body.lower())

    def test_cli_v120_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "phantom.db")
            self.assertEqual(cli_main(["--db", db, "challenge", "add", "Box"]), 0)
            self.assertEqual(cli_main(["pwn", "cyclic", "16"]), 0)
            self.assertEqual(cli_main(["password", "rules"]), 0)
            self.assertEqual(cli_main(["crypto-extra", "ecc", "--secret", "7"]), 0)
            docker = Path(tmp) / "Dockerfile"
            docker.write_text("FROM ubuntu\nUSER root\n")
            self.assertEqual(cli_main(["cloud-audit", str(docker)]), 0)
            capture = Path(tmp) / "x.pcap"
            capture.write_bytes(_pcap_http())
            self.assertEqual(cli_main(["pcap", str(capture), "--markdown"]), 0)
            report = Path(tmp) / "report.html"
            self.assertEqual(cli_main(["--db", db, "report", "--out", str(report)]), 0)
            self.assertIn("<html", report.read_text().lower())
            backup = Path(tmp) / "backup.bin"
            self.assertEqual(cli_main(["--db", db, "backup", "export",
                                       "--out", str(backup),
                                       "--passphrase", "test-passphrase"]), 0)
            self.assertEqual(cli_main(["--db", db, "backup", "metadata",
                                       str(backup)]), 0)
            self.assertEqual(cli_main(["--db", db, "search", "Box"]), 0)


if __name__ == "__main__":
    unittest.main()
