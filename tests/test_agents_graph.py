"""Tests: agent panel + critic, drag-and-drop recipe editor
(served markup/JS), attack graph, credential reuse, deeper APK
automation. All provider/device interaction is mocked locally."""
import io
import json
import os
import tempfile
import unittest
import urllib.request

os.environ.setdefault("DJN_PHANTOM_PASSPHRASE", "test-passphrase-v100")

from djn_phantom import agents, apk_deep, attack_graph, cred_reuse, recipes
from djn_phantom.db import Store
from djn_phantom.netmap import parse_nmap_xml
from djn_phantom.server import create_server


def make_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.unlink(path)
    return Store(path)


class FakeResponse:
    def __init__(self, payload):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class AgentPanelTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.cid = self.store.add_challenge(
            "Panel Target", category="web", points=30,
            target="10.10.10.9", flag_format=r"HTB\{[^}]+\}")
        self.store.add_note(
            self.cid, "SMB null session confirmed on 445/tcp; "
                      "JWT in cookie; exported=true in the APK manifest.")
        self.store.add_loot(self.cid, "password", "Sup3rSecret!",
                            label="svc-backup", source="smb share")

    def tearDown(self):
        self.store.close()

    def test_offline_panel_and_critic(self):
        result = agents.run_panel(self.store, challenge_id=self.cid,
                                  consent=True)
        self.assertEqual(result["source"], "offline")
        self.assertEqual(set(result["specialists"]),
                         {"web", "ad", "forensics", "crypto", "apk"})
        self.assertTrue(result["findings"])
        for finding in result["findings"]:
            self.assertIn(finding["classification"],
                          agents.CLASSIFICATIONS)
            self.assertTrue(finding["critic_reason"])
            self.assertTrue(finding["requires_approval"])
            self.assertNotIn("Sup3rSecret!", json.dumps(finding))
        self.assertEqual(sum(result["summary"].values()),
                         len(result["findings"]))

    def test_consent_required(self):
        with self.assertRaises(ValueError):
            agents.run_panel(self.store, challenge_id=self.cid,
                             consent=False)

    def test_ai_panel_parallel_with_mock_and_critic(self):
        from djn_phantom import hints
        hints.configure(self.store, "test-key-not-real",
                        "http://127.0.0.1:9/v1", "mock-model")
        calls = []

        def opener(request, timeout=30):
            body = json.loads(request.data.decode("utf-8"))
            prompt = body["messages"][1]["content"]
            calls.append(prompt)
            if "critic" in prompt:
                content = json.dumps([
                    {"index": 0, "classification": "confirmed",
                     "reason": "Concrete evidence cited."},
                    {"index": 1, "classification": "false-positive",
                     "reason": "Unsupported by the context."}])
            elif "Web specialist" in prompt:
                content = json.dumps([
                    {"title": "JWT alg confusion",
                     "detail": "Token uses HS256 with a public key known.",
                     "evidence": "JWT in cookie",
                     "confidence": "high",
                     "proposed_action": "Test RS256 to HS256 confusion."},
                    {"title": "Possible SSRF",
                     "detail": "Maybe an image fetch exists.",
                     "evidence": "", "confidence": "low",
                     "proposed_action": "Probe with the OOB listener."}])
            else:
                content = json.dumps([])
            return FakeResponse(
                {"choices": [{"message": {"content": content}}]})

        result = agents.run_panel(
            self.store, challenge_id=self.cid, consent=True,
            specialists=["web", "crypto"], opener=opener)
        self.assertEqual(result["source"], "ai")
        self.assertGreaterEqual(len(calls), 3)  # 2 specialists + critic
        web = [f for f in result["findings"] if f["specialist"] == "web"]
        self.assertEqual(web[0]["classification"], "confirmed")
        self.assertEqual(web[1]["classification"], "false-positive")
        # The API key never reaches the database file in plain text.
        with open(self.store.path, "rb") as fh:
            self.assertNotIn(b"test-key-not-real", fh.read())

    def test_critic_rules(self):
        findings = [
            {"specialist": "web", "title": "x", "detail": "confirmed open",
             "evidence": "445/tcp open", "confidence": "high",
             "proposed_action": "a"},
            {"specialist": "web", "title": "y", "detail": "maybe something",
             "evidence": "", "confidence": "low", "proposed_action": "b"},
            {"specialist": "web", "title": "z", "detail": "plausible",
             "evidence": "keyword: jwt", "confidence": "medium",
             "proposed_action": "c"},
        ]
        reviewed = agents.criticise(findings)
        self.assertEqual([f["classification"] for f in reviewed],
                         ["confirmed", "false-positive", "lead"])


class AttackGraphTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.cid = self.store.add_challenge(
            "Graph Target", category="misc", target="10.10.10.9")
        self.store.add_note(self.cid, "445/tcp SMB open; pivot via chisel "
                                      "to the internal network.")
        self.store.add_loot(self.cid, "user", "svc-backup", label="user")
        self.store.add_loot(self.cid, "password", "Sup3rSecret!",
                            label="svc-backup")
        self.store.add_flag_attempt(self.cid, "HTB{graph_flag}")

    def tearDown(self):
        self.store.close()

    def test_graph_structure_and_masking(self):
        xml = """<nmaprun scanner="nmap"><host>
          <status state="up"/><address addr="10.10.10.9" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="445"><state state="open"/>
          <service name="microsoft-ds" product="Samba" version="4.6"/>
          </port></ports></host></nmaprun>"""
        graph = attack_graph.build_graph(
            self.store, self.cid, network=parse_nmap_xml(xml))
        kinds = {n["kind"] for n in graph["nodes"]}
        self.assertTrue({"target", "service", "finding", "credential",
                         "flag", "pivot"} <= kinds)
        blob = json.dumps(graph)
        self.assertNotIn("Sup3rSecret!", blob)
        self.assertNotIn("HTB{graph_flag}", blob)
        svg = attack_graph.render_svg(graph)
        self.assertIn("<svg", svg)
        self.assertIn("graph-node", svg)
        self.assertIn("Attack Graph", svg)
        self.assertNotIn("Sup3rSecret!", svg)

    def test_graph_without_network_uses_notes(self):
        graph = attack_graph.build_graph(self.store, self.cid)
        self.assertGreaterEqual(graph["counts"]["service"], 1)
        self.assertGreaterEqual(graph["counts"]["pivot"], 1)


class CredReuseTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.cid = self.store.add_challenge(
            "Reuse Target", category="misc", target="10.10.10.9")
        self.store.add_loot(self.cid, "user", "svc-backup")
        self.store.add_loot(self.cid, "password", "Sup3rSecret!",
                            label="svc-backup")

    def tearDown(self):
        self.store.close()

    def test_plan_masked_and_capped(self):
        plan = cred_reuse.build_plan(self.store, self.cid,
                                     services=["ssh", "smb"],
                                     max_attempts=500, delay_seconds=0)
        self.assertEqual(plan["max_attempts"], cred_reuse.MAX_ATTEMPTS_HARD)
        self.assertGreaterEqual(plan["delay_seconds"], 1.0)
        self.assertIn("lock", plan["warning"].lower())
        for attempt in plan["attempts"]:
            self.assertNotIn("Sup3rSecret!", attempt["display_command"])

    def test_run_requires_confirmation(self):
        with self.assertRaises(ValueError):
            cred_reuse.run_plan(self.store, self.cid, confirm=False)

    def test_run_with_fake_runner_records_and_links_graph(self):
        sleeps = []

        def fake_runner(attempt, password):
            self.assertEqual(password, "Sup3rSecret!")
            if attempt["service"] == "smb":
                return {"status": "success",
                        "detail": f"Share listing ok with {password}"}
            return {"status": "failed", "detail": "rejected"}

        result = cred_reuse.run_plan(
            self.store, self.cid, services=["ssh", "smb"], confirm=True,
            delay_seconds=1.0, runner_fn=fake_runner,
            sleep_fn=sleeps.append)
        self.assertEqual(result["successes"], ["smb"])
        self.assertEqual(sleeps, [1.0])  # rate limiting between attempts
        attempts = cred_reuse.list_attempts(self.store, self.cid)
        self.assertEqual(len(attempts), 2)
        self.assertNotIn("Sup3rSecret!", json.dumps(attempts))
        with open(self.store.path, "rb") as fh:
            self.assertNotIn(b"Sup3rSecret!", fh.read())
        graph = attack_graph.build_graph(self.store, self.cid)
        labels = [n["label"] for n in graph["nodes"]]
        self.assertTrue(any("Access via SMB" in label for label in labels))

    def test_profiling_generators(self):
        users = cred_reuse.generate_usernames(["John Smith"])
        self.assertIn("john.smith", users)
        self.assertIn("jsmith", users)
        mutations = cred_reuse.mutate_words(["phantom"])
        self.assertIn("Phantom2026!", mutations)


class ApkDeepTests(unittest.TestCase):
    def test_parse_devices(self):
        output = ("List of devices attached\n"
                  "emulator-5554 device product:sdk model:Pixel_6 "
                  "device:emu64a\n"
                  "R5CR123 offline\n")
        devices = apk_deep.parse_adb_devices(output)
        self.assertEqual(len(devices), 2)
        self.assertTrue(devices[0]["emulator"])
        self.assertTrue(devices[0]["ready"])
        self.assertEqual(devices[0]["model"], "Pixel_6")
        self.assertFalse(devices[1]["ready"])

    def test_parse_ui_dump_and_suggested_taps(self):
        xml = """<hierarchy rotation="0">
        <node text="Login" resource-id="com.example:id/login"
              class="android.widget.Button" package="com.example.app"
              content-desc="" clickable="true" enabled="true"
              bounds="[100,200][300,280]"/>
        <node text="HTB{ui_flag}" resource-id="" class="android.widget.TextView"
              package="com.example.app" content-desc="" clickable="false"
              enabled="true" bounds="[0,0][100,50]"/>
        </hierarchy>"""
        parsed = apk_deep.parse_ui_dump(xml)
        self.assertIn("Login", parsed["texts"])
        self.assertEqual(parsed["possible_flags"], ["HTB{ui_flag}"])
        self.assertEqual(len(parsed["suggested_taps"]), 1)
        tap = parsed["suggested_taps"][0]
        self.assertEqual(tap["argv"],
                         ["adb", "shell", "input", "tap", "200", "240"])

    def test_logcat_and_memory_analysis(self):
        log = ("I/ActivityManager: Start com.example.app\n"
               "E/AndroidRuntime: FATAL EXCEPTION\n"
               "D/App: token at https://api.example.test/v1 HTB{log_flag}\n")
        result = apk_deep.analyse_logcat(log, package="com.example.app")
        self.assertEqual(result["possible_flags"], ["HTB{log_flag}"])
        self.assertTrue(result["errors"])
        self.assertTrue(result["package_lines"])
        memory = apk_deep.analyse_memory_strings(
            "[phantom][flag] HTB{mem_flag}\n[phantom][url] https://x.test/")
        self.assertEqual(memory["possible_flags"], ["HTB{mem_flag}"])

    def test_plans_and_execute_gate(self):
        plan = apk_deep.emulator_plan(avd="lab", package="com.example.app")
        argv_steps = [s for s in plan["steps"] if s["argv"]]
        self.assertTrue(argv_steps)
        self.assertTrue(all(s["argv"][0] == "adb" for s in argv_steps))
        data = apk_deep.data_extraction_plan(package="com.example.app")
        self.assertTrue(any("run-as" in s["command"] for s in data["steps"]))
        memory = apk_deep.frida_memory_plan(package="com.example.app")
        self.assertIn("enumerateRanges", memory["script"])
        with self.assertRaises(ValueError):
            apk_deep.execute_step(["adb", "devices"], confirm=False)
        with self.assertRaises(ValueError):
            apk_deep.execute_step(["rm", "-rf", "/"], confirm=True)
        seen = []
        result = apk_deep.execute_step(
            ["adb", "devices"], confirm=True,
            runner_fn=lambda argv: seen.append(argv) or {"output": "ok"})
        self.assertEqual(result["output"], "ok")
        self.assertEqual(seen, [["adb", "devices"]])


class RecipeEditorAndServerTests(unittest.TestCase):
    def test_new_recipe_operations(self):
        result = recipes.run_recipe(
            [{"op": "vigenere_decrypt", "arg": "key"}], "rijvs")
        self.assertEqual(result["result"], "hello")
        self.assertEqual(recipes.run_recipe(
            [{"op": "morse_decode"}], ".... . .-.. .-.. ---")["result"],
            "HELLO")
        self.assertEqual(recipes.run_recipe(
            [{"op": "atbash"}], "svool")["result"], "hello")

    def test_server_auth_and_v100_surface(self):
        store = make_store()
        cid = store.add_challenge("Surface", target="10.10.10.9")
        store.add_loot(cid, "password", "pw123456", label="user")
        server = create_server(store, port=0)
        port = server.server_address[1]
        import threading
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Unauthenticated: 401 login page without module sections.
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/",
                                       timeout=5)
                self.fail("expected 401")
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 401)
                login = exc.read().decode("utf-8")
                self.assertNotIn("tab-team", login)
            headers = {"X-Phantom-Token": server.session_token,
                       "Content-Type": "application/json"}
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/", headers=headers)
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 200)
                page = response.read().decode("utf-8")
            # Module sections live in the authenticated page, plus
            # the current tabs. The script ships as a static asset
            # (strict CSP), so its markers are checked there.
            for marker in ("tab-team", "tab-training", "tab-recipes",
                           "tab-agents", "tab-graph", "tab-credreuse",
                           "tab-apkdeep", "rc-chain", "rc-palette"):
                self.assertIn(marker, page)
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/static/app.js",
                    timeout=5) as response:
                script = response.read().decode("utf-8")
            for marker in ("dragstart", "recipeAdd", "runAgents",
                           "loadGraph", "credPlan", "apkDeepPlan"):
                self.assertIn(marker, script)
            # Attack graph API.
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/attack-graph",
                data=json.dumps({"challenge_id": cid}).encode(),
                headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                payload = json.loads(response.read().decode("utf-8"))
            self.assertIn("<svg", payload["svg"])
            # Agent panel API (offline, consent given).
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/agents/run",
                data=json.dumps({"challenge_id": cid, "consent": True,
                                 "specialists": ["web"]}).encode(),
                headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                payload = json.loads(response.read().decode("utf-8"))
            self.assertEqual(payload["source"], "offline")
            self.assertTrue(payload["findings"])
        finally:
            server.shutdown()
            server.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
