"""v1.1.0 tests: flashcards, snippets, OCR and Shodan/Censys intel.

All execution and network interaction is mocked locally. No real tool
is run and no real provider is contacted.
"""
import base64
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

os.environ.setdefault("DJN_PHANTOM_PASSPHRASE", "test-passphrase-v110")

from djn_phantom import flashcards, intel, ocr, snippets
from djn_phantom.db import Store

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)


def make_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.unlink(path)
    return Store(path)


class FlashcardTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()

    def tearDown(self):
        self.store.close()

    def test_sm2_progression(self):
        card = flashcards.add_card(self.store, "Q", "A", now=NOW)
        self.assertEqual(card["ease"], 2.5)
        self.assertEqual(len(flashcards.due_cards(self.store, now=NOW)), 1)

        card = flashcards.review_card(self.store, card["id"], 5, now=NOW)
        self.assertEqual((card["repetitions"], card["interval_days"]), (1, 1))
        self.assertAlmostEqual(card["ease"], 2.6)
        self.assertEqual(flashcards.due_cards(self.store, now=NOW), [])

        later = NOW + timedelta(days=1)
        card = flashcards.review_card(self.store, card["id"], 5, now=later)
        self.assertEqual((card["repetitions"], card["interval_days"]), (2, 6))

        later += timedelta(days=6)
        card = flashcards.review_card(self.store, card["id"], 4, now=later)
        self.assertEqual(card["repetitions"], 3)
        # interval = round(6 * ease); ease after grade 4 stays 2.7
        self.assertEqual(card["interval_days"], round(6 * card["ease"]))
        self.assertGreater(card["interval_days"], 6)

    def test_sm2_reset_and_ease_floor(self):
        card = flashcards.add_card(self.store, "Q", "A", now=NOW)
        flashcards.review_card(self.store, card["id"], 5, now=NOW)
        flashcards.review_card(self.store, card["id"], 5,
                               now=NOW + timedelta(days=1))
        card = flashcards.review_card(self.store, card["id"], 1,
                                      now=NOW + timedelta(days=7))
        self.assertEqual(card["repetitions"], 0)
        self.assertEqual(card["interval_days"], 1)
        self.assertEqual(card["lapses"], 1)
        for _ in range(10):
            card = flashcards.review_card(self.store, card["id"], 0, now=NOW)
        self.assertEqual(card["ease"], flashcards.MIN_EASE)
        with self.assertRaises(ValueError):
            flashcards.review_card(self.store, card["id"], 6, now=NOW)

    def test_due_and_stats(self):
        flashcards.add_card(self.store, "Q1", "A1", now=NOW)
        second = flashcards.add_card(self.store, "Q2", "A2", now=NOW)
        flashcards.review_card(self.store, second["id"], 5, now=NOW)
        stats = flashcards.stats(self.store, now=NOW)
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["due"], 1)
        self.assertEqual(stats["new"], 1)
        due = flashcards.due_cards(self.store, now=NOW + timedelta(days=2))
        self.assertEqual(len(due), 2)

    def test_generate_from_notes(self):
        cid = self.store.add_challenge("Notes Target", category="web")
        self.store.add_note(
            cid,
            "IDOR: change the object id and observe the response\n"
            "JWT alg confusion -> sign HS256 with the public key\n"
            "The upload filter only checks the file extension value\n"
            "short")
        result = flashcards.generate_from_notes(self.store, cid)
        self.assertEqual(result["created"], 3)
        cards = flashcards.list_cards(self.store, source=f"notes:{cid}")
        fronts = [c["front"] for c in cards]
        self.assertIn("IDOR", fronts)
        self.assertIn("JWT alg confusion", fronts)
        self.assertTrue(any("[...]" in front for front in fronts))
        # Idempotent on re-run.
        again = flashcards.generate_from_notes(self.store, cid)
        self.assertEqual(again["created"], 0)

    def test_generate_from_techniques_and_json_round_trip(self):
        result = flashcards.generate_from_techniques(self.store)
        self.assertEqual(result["created"], len(flashcards.TECHNIQUES))
        self.assertEqual(
            flashcards.generate_from_techniques(self.store)["created"], 0)
        exported = flashcards.export_json(self.store)
        other = make_store()
        try:
            imported = flashcards.import_json(other, exported)
            self.assertEqual(imported["created"], len(flashcards.TECHNIQUES))
            self.assertEqual(flashcards.stats(other)["total"],
                             len(flashcards.TECHNIQUES))
            with self.assertRaises(ValueError):
                flashcards.import_json(other, "not json")
        finally:
            other.close()


class SnippetTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()

    def tearDown(self):
        self.store.close()

    def test_crud_search_and_render(self):
        snippets.add_snippet(self.store, "scan", "nmap -sV {{target}}",
                             tags="nmap,enumeration",
                             description="Service scan")
        with self.assertRaises(ValueError):
            snippets.add_snippet(self.store, "scan", "nmap {{target}}")
        self.assertEqual(len(snippets.search_snippets(self.store, "nmap")), 1)
        self.assertEqual(len(snippets.search_snippets(self.store, "absent")), 0)
        rendered = snippets.render_snippet(
            snippets.get_snippet(self.store, "scan"), {"target": "10.0.0.1"})
        self.assertEqual(rendered["text"], "nmap -sV 10.0.0.1")
        self.assertTrue(rendered["complete"])
        missing = snippets.render_snippet(
            snippets.get_snippet(self.store, "scan"), {})
        self.assertEqual(missing["missing"], ["target"])
        self.assertIn("{{target}}", missing["text"])
        self.assertTrue(snippets.delete_snippet(self.store, "scan"))
        self.assertIsNone(snippets.get_snippet(self.store, "scan"))

    def test_export_import_validation(self):
        snippets.seed_snippets(self.store)
        exported = snippets.export_json(self.store)
        other = make_store()
        try:
            result = snippets.import_json(other, exported)
            self.assertEqual(result["created"], len(snippets.SEED_SNIPPETS))
            again = snippets.import_json(other, exported)
            self.assertEqual(again["created"], 0)
            self.assertEqual(again["skipped"], len(snippets.SEED_SNIPPETS))
            bad = snippets.import_json(
                other, json.dumps({"snippets": [{"name": "x"}, "junk"]}))
            self.assertEqual(bad["skipped"], 2)
            with self.assertRaises(ValueError):
                snippets.import_json(other, "{broken")
        finally:
            other.close()

    def test_seed_is_idempotent(self):
        first = snippets.seed_snippets(self.store)
        second = snippets.seed_snippets(self.store)
        self.assertEqual(first["created"], len(snippets.SEED_SNIPPETS))
        self.assertEqual(second["created"], 0)

    def test_run_refusals(self):
        snippets.seed_snippets(self.store)
        # Python is copy-only even with confirmation.
        result = snippets.run_snippet(
            self.store, "python-http-server", {"port": "8000"},
            confirm=True)
        self.assertFalse(result["executed"])
        self.assertTrue(result["copy_ready"])
        self.assertIn("copy-only", result["reason"])
        # Pipelines are copy-only.
        result = snippets.run_snippet(
            self.store, "strings-flag-grep", {"file": "a.bin"},
            confirm=True)
        self.assertFalse(result["executed"])
        self.assertIn("shell operators", result["reason"])
        # Missing variables refuse execution.
        result = snippets.run_snippet(self.store, "nmap-service-scan", {},
                                      confirm=True)
        self.assertFalse(result["executed"])
        self.assertEqual(result["missing"], ["target"])
        # Allowlisted tool without confirmation refuses with argv preview.
        result = snippets.run_snippet(
            self.store, "nmap-service-scan", {"target": "10.0.0.1"},
            confirm=False)
        self.assertFalse(result["executed"])
        self.assertTrue(result["requires_confirmation"])
        self.assertEqual(result["argv"], ["nmap", "-sV", "-sC", "10.0.0.1"])
        # Non-allowlisted tool refuses.
        snippets.add_snippet(self.store, "echo-test", "echo {{word}}")
        result = snippets.run_snippet(
            self.store, "echo-test", {"word": "hello"}, confirm=True)
        self.assertFalse(result["executed"])
        self.assertIn("allowlist", result["reason"])

    def test_run_allowlisted_with_fake_runner(self):
        snippets.seed_snippets(self.store)
        seen = []

        def fake_runner(argv):
            seen.append(argv)
            return {"argv": argv, "returncode": 0, "output": "open"}

        result = snippets.run_snippet(
            self.store, "nmap-service-scan", {"target": "10.0.0.1"},
            confirm=True, runner_fn=fake_runner)
        self.assertTrue(result["executed"])
        self.assertEqual(seen, [["nmap", "-sV", "-sC", "10.0.0.1"]])
        self.assertEqual(result["result"]["output"], "open")


class OcrTests(unittest.TestCase):
    def test_unavailable_is_graceful(self):
        detection = ocr.detect_ocr(which_fn=lambda name: None)
        self.assertFalse(detection["available"])
        self.assertIn("apt install", detection["install_command"])
        result = ocr.ocr_image_bytes(
            b"\x89PNG fake", "shot.png", confirm=True,
            which_fn=lambda name: None)
        self.assertFalse(result["available"])
        self.assertEqual(result["text"], "")
        self.assertEqual(result["flags"], [])
        self.assertIn("tesseract-ocr", result["install_command"])

    def test_confirmation_required(self):
        result = ocr.ocr_image_bytes(
            b"\x89PNG fake", "shot.png", confirm=False,
            which_fn=lambda name: "/usr/bin/tesseract")
        self.assertTrue(result["available"])
        self.assertFalse(result["executed"])
        self.assertTrue(result["requires_confirmation"])

    def test_mock_runner_extraction(self):
        seen = []

        def fake_runner(argv):
            seen.append(argv)
            return {"output": "Flag HTB{ocr_flag} at https://x.test/a "
                              "mail admin@x.test"}

        result = ocr.ocr_image_bytes(
            b"\x89PNG fake", "shot.png", confirm=True,
            runner_fn=fake_runner, which_fn=lambda name: None)
        self.assertTrue(result["executed"])
        self.assertEqual(result["flags"], ["HTB{ocr_flag}"])
        self.assertEqual(result["urls"], ["https://x.test/a"])
        self.assertEqual(result["emails"], ["admin@x.test"])
        self.assertEqual(seen[0][0], "tesseract")
        self.assertIn("stdout", seen[0])
        # Temporary image file is removed afterwards.
        self.assertFalse(os.path.exists(seen[0][1]))

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            ocr.ocr_image_bytes(b"", "shot.png", confirm=True)
        with self.assertRaises(ValueError):
            ocr.ocr_image_file("/nonexistent/shot.png", confirm=True)


class IntelTests(unittest.TestCase):
    SHODAN_KEY = "shodan-test-key-12345"
    CENSYS_ID = "censys-test-id-678"
    CENSYS_SECRET = "censys-test-secret-abc"

    def setUp(self):
        self.store = make_store()
        intel.configure(self.store, "shodan", self.SHODAN_KEY)
        intel.configure(self.store, "censys", self.CENSYS_SECRET,
                        api_id=self.CENSYS_ID)

    def tearDown(self):
        self.store.close()

    def test_config_status_and_encryption(self):
        status = intel.config_status(self.store)
        self.assertTrue(status["shodan"]["configured"])
        self.assertTrue(status["censys"]["configured"])
        blob = json.dumps(status)
        for secret in (self.SHODAN_KEY, self.CENSYS_ID, self.CENSYS_SECRET):
            self.assertNotIn(secret, blob)
        with open(self.store.path, "rb") as handle:
            raw = handle.read()
        for secret in (self.SHODAN_KEY, self.CENSYS_ID, self.CENSYS_SECRET):
            self.assertNotIn(secret.encode(), raw)
        with self.assertRaises(ValueError):
            intel.configure(self.store, "unknown", "key")
        with self.assertRaises(ValueError):
            intel.configure(self.store, "censys", "secret-only")

    def test_confirm_required(self):
        calls = []

        def transport(url, headers):
            calls.append(url)
            return 200, {}

        with self.assertRaises(ValueError):
            intel.shodan_host(self.store, "10.0.0.1", transport=transport)
        with self.assertRaises(ValueError):
            intel.shodan_search(self.store, "apache", transport=transport)
        with self.assertRaises(ValueError):
            intel.censys_host(self.store, "10.0.0.1", transport=transport)
        self.assertEqual(calls, [])

    def test_shodan_host_mock(self):
        seen = {}

        def transport(url, headers):
            seen["url"] = url
            seen["headers"] = headers
            return 200, {
                "ip_str": "10.0.0.1", "org": "Example Org",
                "country_name": "Egypt", "city": "Cairo",
                "ports": [22, 80], "hostnames": ["host.example"],
                "vulns": {"CVE-2021-0001": {}},
                "data": [{"port": 22, "transport": "tcp",
                          "product": "OpenSSH", "version": "8.9",
                          "data": "SSH-2.0-OpenSSH " + "x" * 900}],
            }

        result = intel.shodan_host(self.store, "10.0.0.1", confirm=True,
                                   transport=transport)
        self.assertIn("api.shodan.io/shodan/host/10.0.0.1", seen["url"])
        self.assertIn("key=" + self.SHODAN_KEY, seen["url"])
        self.assertEqual(result["org"], "Example Org")
        self.assertEqual(result["ports"], [22, 80])
        self.assertEqual(result["vulns"], ["CVE-2021-0001"])
        self.assertLessEqual(len(result["services"][0]["banner"]), 520)
        self.assertNotIn(self.SHODAN_KEY, json.dumps(result))

    def test_shodan_search_mock_and_validation(self):
        def transport(url, headers):
            self.assertIn("query=apache", url)
            return 200, {"total": 1, "matches": [
                {"ip_str": "10.0.0.2", "org": "Example", "ports": [80],
                 "data": []}]}

        result = intel.shodan_search(self.store, "apache", confirm=True,
                                     transport=transport)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["matches"][0]["ip"], "10.0.0.2")
        self.assertNotIn(self.SHODAN_KEY, json.dumps(result))
        with self.assertRaises(ValueError):
            intel.shodan_host(self.store, "not-an-ip", confirm=True,
                              transport=transport)
        with self.assertRaises(ValueError):
            intel.shodan_search(self.store, "  ", confirm=True,
                                transport=transport)

    def test_censys_host_mock(self):
        seen = {}

        def transport(url, headers):
            seen["url"] = url
            seen["headers"] = headers
            return 200, {"result": {
                "ip": "10.0.0.3",
                "location": {"country": "Egypt", "city": "Cairo"},
                "autonomous_system": {"asn": 12345, "name": "Example AS"},
                "services": [{"port": 443, "transport_protocol": "tcp",
                              "service_name": "HTTP",
                              "banner": "HTTP/1.1 200 OK",
                              "software": [{"product": "nginx"}]}],
            }}

        result = intel.censys_host(self.store, "10.0.0.3", confirm=True,
                                   transport=transport)
        self.assertIn("search.censys.io/api/v2/hosts/10.0.0.3", seen["url"])
        auth = seen["headers"]["Authorization"]
        self.assertTrue(auth.startswith("Basic "))
        decoded = base64.b64decode(auth.split(" ", 1)[1]).decode()
        self.assertEqual(decoded, f"{self.CENSYS_ID}:{self.CENSYS_SECRET}")
        self.assertEqual(result["ports"], [443])
        self.assertEqual(result["services"][0]["product"], "nginx")
        blob = json.dumps(result)
        self.assertNotIn(self.CENSYS_ID, blob)
        self.assertNotIn(self.CENSYS_SECRET, blob)

    def test_error_redacts_key(self):
        def transport(url, headers):
            return 401, {"error": f"bad key {self.SHODAN_KEY} in {url}"}

        with self.assertRaises(ValueError) as ctx:
            intel.shodan_host(self.store, "10.0.0.1", confirm=True,
                              transport=transport)
        self.assertNotIn(self.SHODAN_KEY, str(ctx.exception))
        self.assertIn("401", str(ctx.exception))

    def test_unconfigured_provider(self):
        other = make_store()
        try:
            self.assertFalse(
                intel.config_status(other)["shodan"]["configured"])
            with self.assertRaises(ValueError):
                intel.shodan_host(other, "10.0.0.1", confirm=True,
                                  transport=lambda url, headers: (200, {}))
        finally:
            other.close()


if __name__ == "__main__":
    unittest.main()
