"""v1.2.0 tests: IPA autopsy, HTML report builder, search and backup.

The IPA fixture is a synthetic archive built in memory: a binary or XML
Info.plist, a hand-built arm64 Mach-O executable with load commands and
a code-signature entitlements slot, an embedded provisioning profile,
a framework, an app extension and a GoogleService-Info.plist. No real
application package is used.
"""
import io
import json
import os
import plistlib
import struct
import tempfile
import unittest
import zipfile
from datetime import datetime

os.environ.setdefault("DJN_PHANTOM_PASSPHRASE", "test-passphrase-v120")

from djn_phantom import flashcards, ipa, report_builder, search_backup, snippets
from djn_phantom.db import Store

SECRET_VALUE = "hunter2-secret-value"
FLAG_VALUE = "TEST{report_flag_value}"
IPA_SECRET = "supersecretvalue123"
IPA_FLAG = "TEST{ipa_flag_123}"


def make_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.unlink(path)
    return Store(path)


def _pad8(raw: bytes) -> bytes:
    return raw + b"\x00" * ((8 - len(raw) % 8) % 8)


def _dylib_command(path: str) -> bytes:
    name = _pad8(path.encode() + b"\x00")
    return struct.pack("<IIIIII", 0x0C, 24 + len(name), 24, 2,
                       0x00010000, 0x00010000) + name


def make_macho(cputype=0x0100000C, crypt_id=0, with_signature=True) -> bytes:
    commands = [
        _dylib_command("/usr/lib/libSystem.B.dylib"),
        _dylib_command("@rpath/Alamofire.framework/Alamofire"),
        struct.pack("<II", 0x1B, 24) + bytes(range(16)),  # LC_UUID
        struct.pack("<III", 0x8000001C, 12 + len(_pad8(
            b"@executable_path/Frameworks\x00")), 12)
        + _pad8(b"@executable_path/Frameworks\x00"),  # LC_RPATH
        struct.pack("<IIIII", 0x2C, 20, 0, 4096, crypt_id),
        struct.pack("<IIIIII", 0x32, 24, 2, 13 << 16, 17 << 16, 0),
    ]
    strings = b"\x00".join([
        b"https://api.example.test/v1/login",
        b"http://insecure.example.test/legacy",
        ("api_key = " + IPA_SECRET).encode(),
        IPA_FLAG.encode(),
        b"support@example.test",
        b"/usr/lib/frida-agent.dylib",
        b"com.example.testapp.session",
    ]) + b"\x00"
    entitlements_xml = plistlib.dumps({
        "application-identifier": "TEAM123456.com.example.testapp",
        "get-task-allow": True,
    }, fmt=plistlib.FMT_XML)
    blob = struct.pack(">II", 0xFADE7171,
                       8 + len(entitlements_xml)) + entitlements_xml
    superblob = (struct.pack(">III", 0xFADE0CC0, 20 + len(blob), 1)
                 + struct.pack(">II", 5, 20) + blob)
    if with_signature:
        signature_offset = 32 + sum(len(c) for c in commands) + 16 \
            + len(strings)
        commands.append(struct.pack("<IIII", 0x1D, 16, signature_offset,
                                    len(superblob)))
    sizeofcmds = sum(len(c) for c in commands)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2,
                         len(commands), sizeofcmds, 0x00200000, 0)
    return header + b"".join(commands) + strings + superblob


def make_fat_macho() -> bytes:
    arm = make_macho(0x0100000C, with_signature=False)
    intel = make_macho(0x01000007, with_signature=False)
    header_size = 8 + 2 * 20
    arm_offset = header_size
    intel_offset = arm_offset + len(arm)
    header = struct.pack(">II", 0xCAFEBABE, 2)
    records = struct.pack(">IIIII", 0x0100000C, 0, arm_offset, len(arm), 0)
    records += struct.pack(">IIIII", 0x01000007, 3, intel_offset,
                           len(intel), 0)
    return header + records + arm + intel


def make_ipa(fmt=plistlib.FMT_BINARY, with_profile=True) -> bytes:
    info = {
        "CFBundleIdentifier": "com.example.testapp",
        "CFBundleName": "TestApp",
        "CFBundleDisplayName": "Test App",
        "CFBundleExecutable": "TestApp",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "MinimumOSVersion": "13.0",
        "DTPlatformName": "iphoneos",
        "UIDeviceFamily": [1, 2],
        "CFBundleURLTypes": [{
            "CFBundleURLName": "com.example.testapp",
            "CFBundleURLSchemes": ["testapp", "testapp-auth"],
        }],
        "LSApplicationQueriesSchemes": ["otherapp"],
        "UIBackgroundModes": ["fetch", "remote-notification"],
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "NSCameraUsageDescription": "Scan QR codes.",
        "NSLocationWhenInUseUsageDescription": "Show nearby venues.",
        "UIFileSharingEnabled": True,
    }
    profile = {
        "Name": "TestApp Development",
        "TeamName": "Example Team",
        "TeamIdentifier": ["TEAM123456"],
        "AppIDName": "TestApp",
        "CreationDate": datetime(2026, 1, 1),
        "ExpirationDate": datetime(2027, 6, 1),
        "ProvisionedDevices": ["device-udid-1", "device-udid-2"],
        "Entitlements": {
            "application-identifier": "TEAM123456.com.example.testapp",
            "get-task-allow": True,
            "aps-environment": "development",
            "keychain-access-groups": ["TEAM123456.com.example.testapp"],
            "com.apple.security.application-groups":
                ["group.com.example.testapp"],
        },
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/TestApp.app/Info.plist",
                    plistlib.dumps(info, fmt=fmt))
        zf.writestr("Payload/TestApp.app/TestApp", make_macho())
        zf.writestr("Payload/TestApp.app/GoogleService-Info.plist",
                    plistlib.dumps({
                        "API_KEY": "AIza" + "A" * 35,
                        "PROJECT_ID": "testapp-example",
                    }, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/TestApp.app/Frameworks/Alamofire.framework/"
                    "Alamofire", make_macho(with_signature=False))
        zf.writestr("Payload/TestApp.app/Frameworks/libcrypto.dylib",
                    make_macho(with_signature=False))
        zf.writestr("Payload/TestApp.app/PlugIns/ShareExtension.appex/"
                    "Info.plist", plistlib.dumps(
                        {"CFBundleIdentifier":
                         "com.example.testapp.share"}, fmt=fmt))
        zf.writestr("Payload/TestApp.app/Assets.car", b"\x00" * 64)
        if with_profile:
            zf.writestr(
                "Payload/TestApp.app/embedded.mobileprovision",
                b"\x30\x82\x10\x00CMS-JUNK"
                + plistlib.dumps(profile, fmt=plistlib.FMT_XML)
                + b"\x00\xfftrailer")
    return buffer.getvalue()


class IpaTests(unittest.TestCase):
    def test_binary_plist_full_analysis(self):
        result = ipa.analyze_ipa_bytes(make_ipa(), "TestApp.ipa")
        self.assertEqual(result["app_bundle"], "Payload/TestApp.app")
        self.assertEqual(result["bundle_id"], "com.example.testapp")
        self.assertEqual(result["app_name"], "Test App")
        self.assertEqual(result["version"], "1.2.3")
        self.assertEqual(result["build"], "42")
        self.assertEqual(result["minimum_os"], "13.0")
        self.assertEqual(result["url_schemes"], ["testapp", "testapp-auth"])
        self.assertEqual(result["queries_schemes"], ["otherapp"])
        self.assertIn("remote-notification", result["background_modes"])
        self.assertTrue(
            result["app_transport_security"]["allows_arbitrary_loads"])
        self.assertIn("NSCameraUsageDescription",
                      result["usage_descriptions"])
        self.assertEqual(result["frameworks"], ["Alamofire.framework"])
        self.assertEqual(result["app_extensions"], ["ShareExtension.appex"])
        self.assertEqual(len(result["dylib_files"]), 1)

        provisioning = result["provisioning"]
        self.assertEqual(provisioning["team_name"], "Example Team")
        self.assertEqual(provisioning["provisioned_device_count"], 2)
        self.assertFalse(provisioning["expired"])
        self.assertEqual(result["entitlements_source"],
                         "embedded.mobileprovision")
        self.assertTrue(result["entitlements"]["get-task-allow"])
        self.assertEqual(result["entitlements"]["aps-environment"],
                         "development")

        macho = result["macho"]
        self.assertFalse(macho["fat"])
        slice_info = macho["slices"][0]
        self.assertEqual(slice_info["architecture"], "arm64")
        self.assertEqual(slice_info["file_type"], "executable")
        self.assertTrue(slice_info["pie"])
        self.assertFalse(slice_info["encrypted"])
        self.assertEqual(slice_info["platform"], "iOS")
        self.assertEqual(slice_info["minimum_os"], "13.0.0")
        self.assertIn("/usr/lib/libSystem.B.dylib", slice_info["dylibs"])
        self.assertIn("@rpath/Alamofire.framework/Alamofire",
                      slice_info["dylibs"])
        self.assertIn("@executable_path/Frameworks", slice_info["rpaths"])
        command_names = [c["command"] for c in slice_info["load_commands"]]
        self.assertIn("LC_CODE_SIGNATURE", command_names)
        self.assertIn("LC_ENCRYPTION_INFO_64", command_names)
        # Entitlements slot of the code signature is also recovered.
        self.assertTrue(slice_info["entitlements"]["get-task-allow"])

        self.assertIn("https://api.example.test/v1/login", result["urls"])
        self.assertIn(IPA_FLAG, result["possible_flags"])
        secret_types = {s["type"] for s in result["secrets"]}
        self.assertIn("Generic secret assignment", secret_types)
        self.assertIn("Google API key", secret_types)
        titles = {f["title"]: f["severity"] for f in result["findings"]}
        self.assertEqual(titles["App Transport Security disabled"], "medium")
        self.assertEqual(titles["Debuggable build (get-task-allow)"], "high")
        self.assertEqual(titles["Possible embedded secrets"], "high")
        self.assertIn("Custom URL schemes registered", titles)
        self.assertIn("Jailbreak or instrumentation checks present", titles)

    def test_xml_plist_and_code_signature_entitlements(self):
        result = ipa.analyze_ipa_bytes(
            make_ipa(fmt=plistlib.FMT_XML, with_profile=False), "x.ipa")
        self.assertEqual(result["bundle_id"], "com.example.testapp")
        self.assertIsNone(result["provisioning"])
        self.assertEqual(result["entitlements_source"],
                         "Mach-O code signature")
        self.assertTrue(result["entitlements"]["get-task-allow"])

    def test_fat_macho(self):
        macho = ipa.parse_macho(make_fat_macho())
        self.assertTrue(macho["fat"])
        self.assertEqual([s["architecture"] for s in macho["slices"]],
                         ["arm64", "x86_64"])
        with self.assertRaises(ValueError):
            ipa.parse_macho(b"not a macho binary at all")

    def test_invalid_archives(self):
        with self.assertRaises(ValueError):
            ipa.analyze_ipa_bytes(b"", "empty.ipa")
        with self.assertRaises(ValueError):
            ipa.analyze_ipa_bytes(b"plain text, not a zip", "fake.ipa")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("readme.txt", "hello")
        result = ipa.analyze_ipa_bytes(buffer.getvalue(), "notapp.ipa")
        self.assertIsNone(result["app_bundle"])
        self.assertTrue(any("No application bundle" in f["title"]
                            for f in result["findings"]))

    def test_report_markdown_and_redaction(self):
        result = ipa.analyze_ipa_bytes(make_ipa(), "TestApp.ipa")
        report = ipa.report_markdown(result)
        self.assertIn("com.example.testapp", report)
        self.assertIn("testapp://", report)
        self.assertIn("Alamofire.framework", report)
        self.assertIn("get-task-allow", report)
        self.assertIn(IPA_FLAG, report)
        redacted = ipa.report_markdown(result, redact=True)
        self.assertNotIn(IPA_SECRET, redacted)
        self.assertNotIn(IPA_FLAG, redacted)
        self.assertIn("***redacted***", redacted)


class ReportBuilderTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.cid = self.store.add_challenge(
            "Web <script>alert(1)</script>", category="web", points=500,
            flag_format=r"TEST\{[^}]+\}", status="solved",
            target="https://target.example.test")
        self.store.add_note(
            self.cid,
            f"Admin password is {SECRET_VALUE} and the flag is {FLAG_VALUE}")
        self.store.add_flag_attempt(self.cid, FLAG_VALUE)
        self.store.add_loot(self.cid, "password", SECRET_VALUE,
                            label="admin", source="login form")
        self.other = self.store.add_challenge("Other Challenge",
                                              category="crypto")

    def tearDown(self):
        self.store.close()

    def test_report_with_findings_redacted(self):
        findings = [
            {"title": "SQL injection in login", "severity": "high",
             "detail": "Union-based SQL injection extracts the user table.",
             "challenge_id": self.cid,
             "evidence": f"password={SECRET_VALUE}"},
            {"title": "Stored XSS in comments", "severity": "medium",
             "detail": "Cross-site scripting executes in victim browsers."},
        ]
        report = report_builder.build_report(self.store, findings=findings)
        self.assertTrue(report.startswith("<!DOCTYPE html>"))
        self.assertIn("Executive Summary", report)
        self.assertIn("<svg", report)
        self.assertIn("Findings by severity", report)
        self.assertIn("Evidence Appendix", report)
        # MITRE / CWE mapping through mapping.map_finding.
        self.assertIn("T1190", report)
        self.assertIn("CWE-89", report)
        self.assertIn("CWE-79", report)
        # HTML injection from stored data is escaped.
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;", report)
        # Redaction: neither the loot secret nor the flag value leaks,
        # including copies inside notes and finding evidence.
        self.assertNotIn(SECRET_VALUE, report)
        self.assertNotIn(FLAG_VALUE, report)
        self.assertIn("TEST{***redacted***}", report)
        self.assertIn("masked", report)
        # Self-contained: no external resources or scripts.
        self.assertNotIn("http://", report.replace(
            "https://target.example.test", ""))
        self.assertNotIn("<script", report)

    def test_report_unredacted_and_scoped(self):
        report = report_builder.build_report(
            self.store, challenge_id=self.cid, redact=False, findings=[])
        self.assertIn(FLAG_VALUE, report)
        self.assertIn(SECRET_VALUE, report)
        self.assertNotIn("Other Challenge", report)
        with self.assertRaises(ValueError):
            report_builder.build_report(self.store, challenge_id=999999)

    def test_derived_findings_and_svg(self):
        report = report_builder.build_report(self.store)
        self.assertIn("Challenge solved", report)
        self.assertIn("Credential material collected", report)
        self.assertNotIn(SECRET_VALUE, report)
        svg = report_builder.severity_svg({"critical": 2, "info": 1,
                                           "bogus": 5})
        self.assertIn("<svg", svg)
        self.assertIn("Critical", svg)
        self.assertIn(">2<", svg)
        empty = report_builder.severity_svg({})
        self.assertIn(">0<", empty)
        counts = report_builder.severity_counts(
            [{"severity": "HIGH"}, {"severity": "informational"}, "text"])
        self.assertEqual(counts["High"], 1)
        self.assertEqual(counts["Info"], 2)


class SearchBackupTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.cid = self.store.add_challenge(
            "Kerberos Lab", category="ad", points=300,
            description="Active Directory attack path")
        self.store.add_note(
            self.cid,
            f"Kerberoast worked; service password {SECRET_VALUE} reused")
        self.store.add_flag_attempt(self.cid, FLAG_VALUE)
        self.store.add_loot(self.cid, "password", SECRET_VALUE,
                            label="svc-sql", source="kerberoast")
        snippets.add_snippet(self.store, "kerb-scan",
                             "nmap -p 88 {{target}}", tags="kerberos,ad",
                             description="Kerberos port check")
        flashcards.add_card(self.store, "What is kerberoasting?",
                            "Request TGS tickets and crack them offline.",
                            tags="kerberos", source="manual")
        self.store.set_meta("ui_theme", "dark")
        self.store.set_secret("shodan_api_key", "meta-secret-do-not-export")

    def tearDown(self):
        self.store.close()

    def test_global_search(self):
        results = search_backup.global_search(self.store, "kerberos")
        types = {r["type"] for r in results}
        self.assertIn("challenge", types)
        self.assertIn("note", types)
        self.assertIn("snippet", types)
        self.assertIn("flashcard", types)
        self.assertNotIn(SECRET_VALUE, json.dumps(results))
        self.assertNotIn(FLAG_VALUE, json.dumps(results))

        # Searching the exact loot value finds masked loot only.
        loot_results = search_backup.global_search(self.store, SECRET_VALUE)
        loot_hits = [r for r in loot_results if r["type"] == "loot"]
        self.assertEqual(len(loot_hits), 1)
        self.assertIn("masked", loot_hits[0]["value_masked"])
        self.assertNotIn(SECRET_VALUE, json.dumps(loot_results))

        self.assertEqual(search_backup.global_search(self.store, "  "), [])
        self.assertEqual(
            len(search_backup.global_search(self.store, "kerberos",
                                            limit=1)), 1)
        self.assertEqual(
            search_backup.global_search(self.store, "absent-term-xyz"), [])

    def test_backup_round_trip_excludes_secrets(self):
        backup = search_backup.export_backup(
            self.store, "correct horse battery staple")
        self.assertIsInstance(backup, bytes)
        for plaintext in (SECRET_VALUE, FLAG_VALUE,
                          "meta-secret-do-not-export", "Kerberoast worked"):
            self.assertNotIn(plaintext.encode(), backup)
        metadata = search_backup.backup_metadata(backup)
        self.assertEqual(metadata["format"], "djn-phantom-backup")
        self.assertEqual(metadata["iterations"], 600_000)

        restored = make_store()
        try:
            counts = search_backup.import_backup(
                restored, backup, "correct horse battery staple")
            self.assertEqual(counts["challenges"], 1)
            self.assertEqual(counts["notes"], 1)
            self.assertEqual(counts["flags"], 1)
            self.assertEqual(counts["loot"], 1)
            self.assertEqual(counts["snippets"], 1)
            self.assertEqual(counts["flashcards"], 1)
            self.assertGreaterEqual(counts["meta"], 1)
            self.assertEqual(counts["excluded_secret_meta_count"], 1)
            challenge = restored.list_challenges()[0]
            self.assertEqual(challenge["name"], "Kerberos Lab")
            flags = restored.list_flags(challenge["id"])
            self.assertEqual(flags[0]["flag"], FLAG_VALUE)
            loot = restored.list_loot()
            self.assertEqual(loot[0]["value"], SECRET_VALUE)
            self.assertEqual(
                snippets.get_snippet(restored, "kerb-scan")["body"],
                "nmap -p 88 {{target}}")
            self.assertEqual(len(flashcards.list_cards(restored)), 1)
            self.assertEqual(restored.get_meta("ui_theme"), "dark")
            # Secret meta was excluded and is not restored.
            self.assertEqual(restored.get_secret("shodan_api_key"), "")
        finally:
            restored.close()

    def test_backup_wrong_passphrase_and_tamper(self):
        backup = search_backup.export_backup(self.store, "right-passphrase")
        target = make_store()
        try:
            with self.assertRaises(ValueError):
                search_backup.import_backup(target, backup,
                                            "wrong-passphrase")
            self.assertEqual(target.list_challenges(), [])

            tampered = bytearray(backup)
            position = len(tampered) - 12
            tampered[position] = ord("A") if tampered[position] != ord("A") \
                else ord("B")
            with self.assertRaises(ValueError):
                search_backup.import_backup(target, bytes(tampered),
                                            "right-passphrase")
            self.assertEqual(target.list_challenges(), [])

            with self.assertRaises(ValueError):
                search_backup.import_backup(target, b"not a backup",
                                            "right-passphrase")
            with self.assertRaises(ValueError):
                search_backup.export_backup(self.store, "")
        finally:
            target.close()

    def test_backup_replace_and_merge(self):
        backup = search_backup.export_backup(self.store, "merge-passphrase")
        target = make_store()
        try:
            target.add_challenge("Pre-existing", category="misc")
            target.set_secret("keep_me", "destination-secret")
            merged = search_backup.import_backup(
                target, backup, "merge-passphrase")
            self.assertEqual(merged["challenges"], 1)
            self.assertEqual(len(target.list_challenges()), 2)
            again = search_backup.import_backup(
                target, backup, "merge-passphrase")
            self.assertEqual(again["snippets"], 0)
            self.assertEqual(again["skipped"]["snippets"], 1)
            self.assertEqual(again["flashcards"], 0)

            replaced = search_backup.import_backup(
                target, backup, "merge-passphrase", replace=True)
            self.assertTrue(replaced["replace"])
            names = [c["name"] for c in target.list_challenges()]
            self.assertEqual(names, ["Kerberos Lab"])
            # Destination secret meta survives a replace restore.
            self.assertEqual(target.get_secret("keep_me"),
                             "destination-secret")
        finally:
            target.close()

    def test_keyboard_shortcuts(self):
        shortcuts = search_backup.keyboard_shortcuts()
        self.assertTrue(shortcuts)
        keys = {entry["keys"] for entry in shortcuts}
        self.assertIn("Ctrl+K", keys)
        for entry in shortcuts:
            self.assertTrue(entry["action"])
            self.assertTrue(entry["scope"])


if __name__ == "__main__":
    unittest.main()
