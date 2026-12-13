"""Tests for team, training, HTTP and plugin modules. All local; AI and HTTP targets are mocks."""
import json
import struct
import tempfile
import threading
import unittest
import urllib.request
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from djn_phantom import (apk_dynamic, hints, httplab, modes, netmap, osint,
                         plugins, recipes, team, training)
from djn_phantom.db import Store


def make_store(tmp):
    return Store(Path(tmp) / "phantom.db")


class TeamTests(unittest.TestCase):
    def test_two_instances_sync_lock_and_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            alice = make_store(Path(tmp) / "a")
            bob = make_store(Path(tmp) / "b")
            cid = alice.add_challenge("Shared Box", "web", 200)
            alice.add_note(cid, "Found an admin panel.")
            server = team.start_team_server("correct horse battery", port=0)
            try:
                port = server.server_address[1]
                base = f"http://127.0.0.1:{port}"
                merged = team.sync_with_server(
                    base, "correct horse battery", "alice",
                    {**team.export_state(alice),
                     "locks": {"local:Shared Box": "acquire"}})
                self.assertIn("alice", merged["presence"])
                self.assertEqual(merged["locks"]["local:Shared Box"], "alice")
                applied = team.apply_state(bob, merged)
                self.assertEqual(applied["created"], 1)
                self.assertEqual(applied["notes_added"], 1)
                # Bob tries to take Alice's lock: conflict is logged.
                merged2 = team.sync_with_server(
                    base, "correct horse battery", "bob",
                    {**team.export_state(bob),
                     "locks": {"local:Shared Box": "acquire"}})
                self.assertEqual(merged2["locks"]["local:Shared Box"], "alice")
                self.assertTrue(any(c["field"] == "lock"
                                    for c in merged2["conflict_log"]))
                with self.assertRaises(Exception):
                    team.sync_with_server(base, "wrong passphrase here",
                                          "mallory", {"challenges": {}})
            finally:
                server.shutdown()
                alice.close(); bob.close()

    def test_remote_bind_requires_opt_in(self):
        with self.assertRaises(ValueError):
            team.TeamServer(("0.0.0.0", 0), "correct horse battery")
        server = team.TeamServer(("0.0.0.0", 0), "correct horse battery",
                                 allow_remote=True)
        try:
            self.assertIn("WARNING", server.warning)
        finally:
            server.server_close()

    def test_seal_unseal_roundtrip_and_tamper(self):
        envelope = team.seal("correct horse battery", "alice", {"x": 1})
        member, payload = team.unseal("correct horse battery", envelope)
        self.assertEqual((member, payload), ("alice", {"x": 1}))
        envelope["signature"] = "0" * 64
        with self.assertRaises(ValueError):
            team.unseal("correct horse battery", envelope)


class TrainingTests(unittest.TestCase):
    def test_submit_progress_badges_tree_daily(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            wrong = training.submit(store, "enc-1", "phantom{nope}")
            self.assertFalse(wrong["correct"])
            right = training.submit(store, "enc-1",
                                    "phantom{first_layer_decoded}")
            self.assertTrue(right["correct"])
            self.assertEqual(right["xp_awarded"], 50)
            again = training.submit(store, "enc-1",
                                    "phantom{first_layer_decoded}")
            self.assertTrue(again["already_solved"])
            self.assertEqual(again["xp_awarded"], 0)
            progress = training.progress(store)
            self.assertIn("First Steps", progress["badges"])
            crypto = next(n for n in progress["skill_tree"]
                          if n["key"] == "crypto")
            self.assertTrue(crypto["unlocked"])
            self.assertEqual(training.daily_challenge(date(2026, 12, 13)),
                             training.daily_challenge(date(2026, 12, 13)))
            self.assertEqual(len(training.list_challenges(store)), 12)
            store.close()


class ApkDynamicTests(unittest.TestCase):
    def test_detect_templates_repack_patch(self):
        tools = apk_dynamic.detect_tools(
            which=lambda name: "/usr/bin/" + name if name == "adb" else None)
        adb = next(t for t in tools if t["tool"] == "adb")
        self.assertTrue(adb["installed"])
        templates = apk_dynamic.command_templates("app.apk", "com.example.app")
        self.assertIn("adb install", templates["install"])
        self.assertIn("frida -U -f com.example.app", templates["frida_spawn"])
        with self.assertRaises(ValueError):
            apk_dynamic.command_templates("app.apk", "not a package; rm -rf /")
        plan = apk_dynamic.repack_plan("app.apk")
        self.assertEqual(len(plan["steps"]), 8)
        self.assertIn("apksigner", plan["steps"][5]["command"])
        patched = apk_dynamic.patch_manifest_text(
            '<manifest><application android:label="x"></application></manifest>')
        self.assertIn('android:debuggable="true"', patched)
        self.assertIn('android:usesCleartextTraffic="false"', patched)
        self.assertIn("network-security-config",
                      apk_dynamic.network_security_config())
        self.assertIn("ssl_pinning_bypass", apk_dynamic.FRIDA_SCRIPTS)
        with self.assertRaises(ValueError):
            apk_dynamic.run_template(["adb", "devices"], confirm=False)


class _MockTarget(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"hello phantom" if "v=1" in self.path else b"hello other"
        self.send_response(200)
        self.send_header("X-Test", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HttpLabTests(unittest.TestCase):
    def test_send_history_compare_har_and_guards(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockTarget)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with tempfile.TemporaryDirectory() as tmp:
                store = make_store(tmp)
                with self.assertRaises(ValueError):
                    httplab.send_request("GET", base + "/?v=1", store=store)
                with self.assertRaises(ValueError):
                    httplab.send_request(
                        "GET", "http://169.254.169.254/latest/meta-data/",
                        confirm=True, store=store)
                first = httplab.send_request("GET", base + "/?v=1",
                                             confirm=True, store=store)
                second = httplab.send_request("GET", base + "/?v=2",
                                              confirm=True, store=store)
                self.assertEqual(first["status"], 200)
                history = httplab.list_history(store)
                self.assertEqual(len(history), 2)
                diff = httplab.compare_responses(first, second)
                self.assertFalse(diff["identical"])
                self.assertTrue(diff["body_diff"])
                har = json.dumps({"log": {"entries": [{
                    "request": {"method": "POST", "url": base + "/login",
                                "headers": [{"name": "X-A", "value": "1"}],
                                "postData": {"text": "u=admin"}},
                    "response": {"status": 302}}]}})
                imported = httplab.import_har(har)
                self.assertEqual(imported[0]["method"], "POST")
                self.assertEqual(imported[0]["recorded_status"], 302)
                store.close()
        finally:
            server.shutdown()


def _jpeg_with_gps() -> bytes:
    # Minimal little-endian TIFF: IFD0 -> GPS IFD with lat/lon rationals.
    def rationals(values):
        out = b""
        for num, den in values:
            out += struct.pack("<II", num, den)
        return out
    lat = rationals([(30, 1), (2, 1), (3000, 100)])     # 30.041667 N
    lon = rationals([(31, 1), (14, 1), (2400, 100)])    # 31.24 E
    header = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8)
    # IFD0 at 8: one entry (GPS pointer) + next=0 -> 2+12+4 = 18 bytes
    gps_ifd_at = 8 + 18
    # GPS IFD: 4 entries -> 2+48+4 = 54 bytes; rationals follow
    lat_at = gps_ifd_at + 54
    lon_at = lat_at + len(lat)
    ifd0 = struct.pack("<H", 1) + struct.pack(
        "<HHI", 0x8825, 4, 1) + struct.pack("<I", gps_ifd_at) \
        + struct.pack("<I", 0)
    def entry(tag, typ, count, value4):
        return struct.pack("<HHI", tag, typ, count) + value4
    gps = struct.pack("<H", 4)
    gps += entry(1, 2, 2, b"N\x00\x00\x00")
    gps += entry(2, 5, 3, struct.pack("<I", lat_at))
    gps += entry(3, 2, 2, b"E\x00\x00\x00")
    gps += entry(4, 5, 3, struct.pack("<I", lon_at))
    gps += struct.pack("<I", 0)
    tiff = header + ifd0 + gps + lat + lon
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 \
        + b"\xff\xd9"


class OsintTests(unittest.TestCase):
    def test_generators_dns_and_exif(self):
        dorks = osint.google_dorks("example.org")
        self.assertTrue(any("site:example.org" in d["query"] for d in dorks))
        links = osint.username_links("phantom_user")
        self.assertTrue(any("github.com/phantom_user" in l["url"]
                            for l in links))
        refs = osint.reference_links("example.org")
        self.assertTrue(any("crt.sh" in r["url"] for r in refs))
        with mock.patch.object(osint.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            with mock.patch.object(osint.socket, "gethostbyaddr",
                                   return_value=("example.org", [], [])):
                records = osint.dns_lookup("example.org")
        self.assertEqual(records["a"], ["93.184.216.34"])
        gps = osint.exif_gps(_jpeg_with_gps())
        self.assertTrue(gps["found"])
        self.assertAlmostEqual(gps["latitude"], 30.041667, places=5)
        self.assertAlmostEqual(gps["longitude"], 31.24, places=5)
        self.assertFalse(osint.exif_gps(b"not a jpeg")["found"])


class HintsTests(unittest.TestCase):
    def test_offline_config_encryption_mock_and_consent(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            offline = hints.get_hint(store, "web", 1)
            self.assertEqual(offline["source"], "offline")
            hints.configure(store, "sk-test-secret-key",
                            "https://provider.invalid/v1", "test-model")
            raw = Path(tmp, "phantom.db").read_bytes()
            self.assertNotIn(b"sk-test-secret-key", raw)
            with self.assertRaises(ValueError):
                hints.get_hint(store, "web", 2, context="secret notes")
            captured = {}
            class FakeResponse:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self):
                    return json.dumps({"choices": [{"message": {
                        "content": "Check object ids. phantom{leaked}"}}]}
                    ).encode()
            def fake_open(request, timeout=0):
                captured["url"] = request.full_url
                captured["auth"] = request.headers.get("Authorization")
                return FakeResponse()
            result = hints.get_hint(store, "web", 2, context="notes",
                                    include_context=True, opener=fake_open)
            self.assertEqual(result["source"], "ai")
            self.assertNotIn("phantom{leaked}", result["hint"])
            self.assertIn("[flag redacted]", result["hint"])
            self.assertTrue(captured["url"].endswith("/chat/completions"))
            store.close()


class PluginsTests(unittest.TestCase):
    def test_example_run_tamper_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "flag-extractor"
            plugins.write_example_plugin(plugin_dir, "team-key")
            verified = plugins.verify_plugin(plugin_dir, hmac_key="team-key")
            self.assertTrue(verified["verified"])
            result = plugins.run_plugin(
                plugin_dir, {"text": "output phantom{found_it} end"},
                hmac_key="team-key")
            self.assertEqual(result["returncode"], 0)
            self.assertIn("phantom{found_it}", result["output"])
            with self.assertRaises(ValueError):
                plugins.verify_plugin(plugin_dir, hmac_key="wrong-key")
            (plugin_dir / "main.py").write_text("print('tampered')")
            with self.assertRaises(ValueError):
                plugins.verify_plugin(plugin_dir, hmac_key="team-key")
            manifest = json.loads((plugin_dir / "plugin.json").read_text())
            manifest["permissions"] = ["network"]
            (plugin_dir / "plugin.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                plugins.verify_plugin(plugin_dir, hmac_key="team-key")

    def test_ed25519_when_available(self):
        if not plugins.HAS_ED25519:
            self.skipTest("cryptography library unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "p"
            plugins.write_example_plugin(plugin_dir, "k")
            keys = plugins.generate_ed25519_keypair()
            plugins.sign_plugin(plugin_dir,
                                ed25519_private_hex=keys["private_key_hex"])
            verified = plugins.verify_plugin(plugin_dir)
            self.assertEqual(verified["algorithm"], "ed25519")


NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.10.10.3">
 <host><status state="up"/>
  <address addr="10.10.10.3" addrtype="ipv4"/>
  <hostnames><hostname name="lame.htb" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/>
    <service name="ssh" product="OpenSSH" version="7.4"/></port>
   <port protocol="tcp" portid="80"><state state="closed"/>
    <service name="http"/></port>
  </ports>
  <os><osmatch name="Linux 4.x"/></os>
 </host>
</nmaprun>"""


class NetmapRecipesModesTests(unittest.TestCase):
    def test_netmap_parse_and_svg(self):
        network = netmap.parse_nmap_xml(NMAP_XML)
        self.assertEqual(network["host_count"], 1)
        self.assertEqual(network["open_port_count"], 1)
        svg = netmap.render_svg(network)
        self.assertIn("<svg", svg)
        self.assertIn("10.10.10.3", svg)
        self.assertIn("22/tcp ssh", svg)
        with self.assertRaises(ValueError):
            netmap.parse_nmap_xml("<not-nmap/>")

    def test_recipes_run_save_export_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            result = recipes.run_recipe(
                [{"op": "reverse"}, {"op": "hex_decode"}],
                "d756372756675627f546e616f5875686b7d6f647e6168607")
            self.assertEqual(result["flags"], ["phantom{hex_and_reverse}"])
            self.assertEqual(len(result["steps"]), 2)
            recipes.save_recipe(store, "peel",
                                [{"op": "base64_decode"},
                                 {"op": "extract_flags"}])
            exported = recipes.export_recipe(store, "peel")
            other = make_store(Path(tmp) / "other")
            imported = recipes.import_recipe(other, exported)
            self.assertEqual(imported["name"], "peel")
            with self.assertRaises(ValueError):
                recipes.run_recipe([{"op": "rm_rf"}], "x")
            store.close(); other.close()

    def test_modes_and_glossary(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            self.assertEqual(modes.get_mode(store)["mode"], "beginner")
            pro = modes.set_mode(store, "pro")
            self.assertEqual(pro["density"], "compact")
            self.assertFalse(pro["show_guidance"])
            with self.assertRaises(ValueError):
                modes.set_mode(store, "arcade")
            self.assertIn("IDOR", modes.GLOSSARY)
            self.assertIn("target", modes.GUIDED_STEPS)
            store.close()


class ServerAndCliTests(unittest.TestCase):
    def test_server_auth_and_new_apis(self):
        from djn_phantom.server import create_server
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            server = create_server(store, port=0)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                port = server.server_address[1]
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/",
                                           timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                headers = {"X-Phantom-Token": server.session_token}
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/", headers=headers)
                with urllib.request.urlopen(request, timeout=5) as resp:
                    html = resp.read().decode()
                self.assertEqual(resp.status, 200)
                for label in ("Team LAN", "Training", "HTTP Lab", "OSINT",
                              "Solver Recipes", "Beginner mode"):
                    self.assertIn(label, html)
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/training/submit",
                    data=json.dumps({"key": "enc-3",
                                     "flag": "phantom{rot13_is_not_encryption}"}
                                    ).encode(),
                    headers={**headers, "Content-Type": "application/json"},
                    method="POST")
                with urllib.request.urlopen(request, timeout=5) as resp:
                    payload = json.loads(resp.read())
                self.assertTrue(payload["correct"])
            finally:
                server.shutdown()
                store.close()

    def test_cli_new_commands(self):
        from djn_phantom.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "phantom.db")
            self.assertEqual(main(["--db", db, "training", "daily"]), 0)
            self.assertEqual(main(["--db", db, "guide", "mode", "pro"]), 0)
            self.assertEqual(main(["--db", db, "osint", "dorks",
                                   "example.org"]), 0)
            self.assertEqual(main(["--db", db, "apk-dynamic", "tools"]), 0)


if __name__ == "__main__":
    unittest.main()
