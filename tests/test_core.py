import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom.db import Store
from djn_phantom.integrity import verify_manifest, write_manifest
from djn_phantom.vault import Vault
from djn_phantom.writeup import generate_writeup


def make_store(tmp):
    vault = Vault.from_passphrase("test passphrase", b"0123456789abcdef",
                                  iterations=1000)
    return Store(Path(tmp) / "phantom.db", vault=vault)


class VaultTests(unittest.TestCase):
    def test_roundtrip_and_tamper_detection(self):
        vault = Vault.from_passphrase("correct horse", b"salt-salt-salt-1",
                                      iterations=1000)
        token = vault.encrypt("HTB{s3cr3t}")
        self.assertTrue(token.startswith("enc:v1:"))
        self.assertNotIn("s3cr3t", token)
        self.assertEqual(vault.decrypt(token), "HTB{s3cr3t}")
        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        with self.assertRaises(Exception):
            vault.decrypt(tampered)

    def test_wrong_passphrase_fails(self):
        v1 = Vault.from_passphrase("one", b"salt-salt-salt-1", iterations=1000)
        v2 = Vault.from_passphrase("two", b"salt-salt-salt-1", iterations=1000)
        with self.assertRaises(Exception):
            v2.decrypt(v1.encrypt("flag{x}"))

    def test_device_key_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "data" / "device.key"
            vault = Vault.from_device_key(key_path)
            self.assertEqual(oct(key_path.stat().st_mode)[-3:], "600")
            self.assertEqual(oct(key_path.parent.stat().st_mode)[-3:], "700")
            self.assertEqual(vault.decrypt(vault.encrypt("hello")), "hello")


class StoreTests(unittest.TestCase):
    def test_challenge_flag_loot_encrypted_at_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            cid = store.add_challenge("Lame", category="web", points=20,
                                      flag_format=r"HTB\{[^}]+\}", target="10.10.10.3")
            store.add_note(cid, "Found SMB null session.")
            first = store.add_flag_attempt(cid, "HTB{owned}")
            second = store.add_flag_attempt(cid, "HTB{owned}")
            self.assertFalse(first["duplicate"])
            self.assertTrue(second["duplicate"])
            self.assertTrue(first["matches_format"])
            store.add_loot(cid, "password", "hunter2", label="admin")
            store.update_status(cid, "solved")

            self.assertEqual(store.list_flags(cid)[0]["flag"], "HTB{owned}")
            self.assertEqual(store.list_loot(cid)[0]["value"], "hunter2")
            self.assertEqual(store.stats()["solved"], 1)

            # Raw database must not contain the flag or password in plain text.
            raw = sqlite3.connect(str(Path(tmp) / "phantom.db"))
            stored_flag = raw.execute("SELECT flag FROM flags").fetchone()[0]
            stored_loot = raw.execute("SELECT value FROM loot").fetchone()[0]
            self.assertTrue(stored_flag.startswith("enc:v1:"))
            self.assertNotIn("owned", stored_flag)
            self.assertNotIn("hunter2", stored_loot)
            raw.close()
            store.close()

    def test_find_flags_in_text_and_writeup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            cid = store.add_challenge("Web 101", category="web",
                                      flag_format=r"flag\{[^}]+\}")
            found = store.find_flags_in_text(cid, "output... flag{in_the_output} done")
            self.assertEqual(found, ["flag{in_the_output}"])
            store.add_note(cid, "SQL injection in the id parameter.")
            store.add_flag_attempt(cid, "flag{in_the_output}")
            store.add_loot(cid, "password", "p@ssw0rd", label="db")
            writeup = generate_writeup(store, cid)
            self.assertIn("SQL injection", writeup)
            self.assertIn("flag{in_the_output}", writeup)
            redacted = generate_writeup(store, cid, redact=True)
            self.assertNotIn("p@ssw0rd", redacted)
            self.assertNotIn("flag{in_the_output}", redacted)
            store.close()

    def test_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = make_store(tmp)
            with self.assertRaises(ValueError):
                store.add_challenge("")
            with self.assertRaises(Exception):
                store.add_challenge("x", flag_format="[unclosed")
            with self.assertRaises(ValueError):
                store.add_note(999, "note")
            store.close()


class IntegrityTests(unittest.TestCase):
    def test_manifest_verify_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "mod.py").write_text("x = 1\n")
            self.assertEqual(verify_manifest(base)["status"], "no_manifest")
            write_manifest(base)
            self.assertEqual(verify_manifest(base)["status"], "ok")
            (base / "mod.py").write_text("x = 2\n")
            result = verify_manifest(base)
            self.assertEqual(result["status"], "tampered")
            self.assertEqual(result["modified"], ["mod.py"])


if __name__ == "__main__":
    unittest.main()
