"""Tests for Djn Phantom v1.1.0 advanced crypto laboratory and mapping.

All tests are local and deterministic. RSA primes are generated with a
seeded Miller-Rabin search sized for speed.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import unittest

from djn_phantom import crypto_advanced as ca
from djn_phantom import mapping
from djn_phantom.playbooks import ADVANCED_PLAYBOOKS
from djn_phantom.target import WEB_CHECKLISTS


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(rng: random.Random, bits: int) -> int:
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        while not _is_prime(candidate):
            candidate += 2
        return candidate


def _rsa_key(rng: random.Random, bits: int = 128, e: int = 65537):
    p, q = _prime(rng, bits), _prime(rng, bits)
    while q == p:
        q = _prime(rng, bits)
    n, phi = p * q, (p - 1) * (q - 1)
    while math.gcd(e, phi) != 1:
        # Regenerate both primes: with e=3, a single prime congruent to
        # 1 mod 3 makes phi divisible by 3 regardless of the other prime.
        p, q = _prime(rng, bits), _prime(rng, bits)
        n, phi = p * q, (p - 1) * (q - 1)
    return p, q, n, e, pow(e, -1, phi)


class TestWiener(unittest.TestCase):
    def test_recovers_small_private_exponent(self):
        rng = random.Random(20261213)
        p, q = _prime(rng, 256), _prime(rng, 256)
        n, phi = p * q, (p - 1) * (q - 1)
        d = (1 << 40) + 12345
        while math.gcd(d, phi) != 1:
            d += 2
        e = pow(d, -1, phi)
        message = int.from_bytes(b"wiener laboratory message", "big")
        result = ca.rsa_wiener(n, e, pow(message, e, n))
        self.assertTrue(result["vulnerable"])
        self.assertEqual(result["d"], d)
        self.assertEqual({result["p"], result["q"]}, {p, q})
        self.assertEqual(result["plaintext_text"], "wiener laboratory message")
        json.dumps(result)

    def test_not_vulnerable_key(self):
        rng = random.Random(7)
        _, _, n, e, _ = _rsa_key(rng, 128)
        result = ca.rsa_wiener(n, e)
        self.assertFalse(result["vulnerable"])
        self.assertIsNone(result["d"])
        self.assertIn("not small enough", result["detail"])

    def test_continued_fraction_convergents(self):
        terms = ca.continued_fraction(415, 93)
        self.assertEqual(terms, [4, 2, 6, 7])
        self.assertEqual(ca.convergents(terms)[-1], (415, 93))


class TestHastad(unittest.TestCase):
    def test_broadcast_e3(self):
        rng = random.Random(99)
        message = int.from_bytes(b"broadcast secret value", "big")
        pairs = []
        for _ in range(3):
            _, _, n, e, _ = _rsa_key(rng, 128, e=3)
            pairs.append((n, pow(message, e, n)))
        result = ca.rsa_hastad(pairs, 3)
        self.assertTrue(result["success"])
        self.assertEqual(result["m"], message)
        self.assertEqual(result["message_text"], "broadcast secret value")
        json.dumps(result)

    def test_insufficient_ciphertexts(self):
        result = ca.rsa_hastad([(101 * 103, 42)], 3)
        self.assertFalse(result["success"])


class TestCommonFactor(unittest.TestCase):
    def test_shared_prime_found(self):
        rng = random.Random(4242)
        shared = _prime(rng, 128)
        moduli = [shared * _prime(rng, 128), shared * _prime(rng, 128),
                  _prime(rng, 128) * _prime(rng, 128)]
        results = ca.rsa_common_factor(moduli)
        self.assertEqual(results[0]["factor"], shared)
        self.assertEqual(results[1]["factor"], shared)
        self.assertEqual(results[0]["cofactor"], moduli[0] // shared)
        self.assertFalse(results[2]["vulnerable"])
        self.assertIsNone(results[2]["factor"])
        json.dumps(results)


class TestFranklinReiter(unittest.TestCase):
    def test_related_messages_e3(self):
        rng = random.Random(31337)
        _, _, n, e, _ = _rsa_key(rng, 128, e=3)
        m1 = int.from_bytes(b"related message one", "big")
        a, b = 2, 12345
        m2 = a * m1 + b
        result = ca.rsa_franklin_reiter(n, e, pow(m1, e, n), pow(m2, e, n), a, b)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["m1"], m1)
        self.assertEqual(result["m2"], m2)
        self.assertEqual(result["message_text"], "related message one")
        json.dumps(result)

    def test_unrelated_messages_fail_cleanly(self):
        rng = random.Random(5150)
        _, _, n, e, _ = _rsa_key(rng, 128, e=3)
        m1, m2 = 123456789, 987654321
        result = ca.rsa_franklin_reiter(n, e, pow(m1, e, n), pow(m2, e, n), 1, 999)
        self.assertFalse(result["success"])


class TestAES(unittest.TestCase):
    def test_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = ca.AES128(key)
        ciphertext = cipher.encrypt_block(plaintext)
        self.assertEqual(ciphertext.hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(cipher.decrypt_block(ciphertext), plaintext)

    def test_cbc_ecb_roundtrip(self):
        key, iv = bytes(range(16)), bytes(range(16, 32))
        data = b"laboratory data of arbitrary length"
        self.assertEqual(
            ca.aes_cbc_decrypt(key, iv, ca.aes_cbc_encrypt(key, iv, data)), data)
        self.assertEqual(
            ca.aes_ecb_decrypt(key, ca.aes_ecb_encrypt(key, data)), data)


class TestPaddingOracle(unittest.TestCase):
    def test_attack_recovers_plaintext(self):
        plaintext = b"padding oracle lab!!"  # 20 bytes: two blocks with padding
        lab = ca.make_lab_oracle(plaintext, key=bytes(range(16)),
                                 iv=bytes(range(16, 32)))
        self.assertEqual(len(lab.ciphertext), 32)
        result = ca.padding_oracle_attack(lab, lab.iv, lab.ciphertext,
                                          max_queries=9000)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["plaintext_text"], plaintext.decode())
        self.assertLessEqual(result["queries"], 9000)
        self.assertGreater(result["queries"], 0)
        json.dumps(result)
        json.dumps(lab.info())
        self.assertTrue(lab.guidance())


class TestEcbLab(unittest.TestCase):
    def test_forge_admin(self):
        lab = ca.ecb_lab(key=bytes(range(16)))
        normal = lab.decrypt_profile(lab.profile_for("user@example.com"))
        self.assertEqual(normal["role"], "user")
        forged = ca.ecb_forge_admin(lab, "user@example.com")
        profile = lab.decrypt_profile(forged)
        self.assertEqual(profile["role"], "admin")
        result = ca.ecb_forge_admin_result(lab, "user@example.com")
        self.assertEqual(result["decrypted_profile"]["role"], "admin")
        json.dumps(result)


class TestCbcLab(unittest.TestCase):
    def test_bitflip_admin(self):
        lab = ca.cbc_lab(key=bytes(range(16)), iv=bytes(range(16, 32)))
        iv, ciphertext = lab.encrypt_userdata(";admin=true;")
        self.assertFalse(lab.is_admin(iv, ciphertext))
        forged_iv, forged = ca.cbc_bitflip_admin(lab)
        self.assertTrue(lab.is_admin(forged_iv, forged))
        self.assertIn(b";admin=true;", lab.decrypt(forged_iv, forged))
        result = ca.cbc_bitflip_admin_result(lab)
        self.assertTrue(result["is_admin"])
        json.dumps(result)


class TestLengthExtension(unittest.TestCase):
    def _check(self, algo: str):
        secret = b"s3cr3t-key-42"  # 13 bytes
        data = b"user=guest&role=user"
        append = b"&role=admin"
        original_hash = hashlib.new(algo, secret + data).hexdigest()
        result = ca.length_extension(algo, original_hash, len(data), append,
                                     secret_len_range=(1, 32))
        self.assertEqual(len(result["candidates"]), 32)
        candidate = next(c for c in result["candidates"]
                         if c["secret_len"] == len(secret))
        forged_suffix = bytes.fromhex(candidate["forged_data_hex"])
        self.assertTrue(forged_suffix.endswith(append))
        expected = hashlib.new(algo, secret + data + forged_suffix).hexdigest()
        self.assertEqual(candidate["new_hash"], expected)
        self.assertTrue(ca.verify_length_extension(
            algo, secret, data, append, candidate))
        json.dumps(result)

    def test_md5(self):
        self._check("md5")

    def test_sha1(self):
        self._check("sha1")

    def test_single_secret_length(self):
        secret, data, append = b"key", b"data", b"more"
        original_hash = hashlib.md5(secret + data).hexdigest()
        result = ca.length_extension("md5", original_hash, len(data), append,
                                     secret_len=len(secret))
        self.assertEqual(len(result["candidates"]), 1)
        self.assertTrue(ca.verify_length_extension(
            "md5", secret, data, append, result["candidates"][0]))


class TestMapping(unittest.TestCase):
    def _assert_entry_shape(self, entry):
        self.assertTrue(entry["mitre"])
        for technique in entry["mitre"]:
            self.assertTrue(technique["id"])
            self.assertTrue(technique["name"])
            self.assertTrue(technique["tactic"])
        self.assertTrue(entry["cwe"])
        for weakness in entry["cwe"]:
            self.assertTrue(weakness["id"].startswith("CWE-"))
            self.assertTrue(weakness["name"])
        self.assertTrue(entry["remediation"])
        self.assertTrue(entry["severity_guidance"])

    def test_all_checklist_keys_covered(self):
        self.assertEqual(set(mapping.CHECKLIST_MAPPINGS), set(WEB_CHECKLISTS))
        for key in WEB_CHECKLISTS:
            self._assert_entry_shape(mapping.map_checklist(key))

    def test_all_playbook_keys_covered(self):
        self.assertEqual(set(mapping.PLAYBOOK_MAPPINGS), set(ADVANCED_PLAYBOOKS))
        for key in ADVANCED_PLAYBOOKS:
            self._assert_entry_shape(mapping.map_playbook(key))

    def test_keyword_findings(self):
        cases = {
            "SQL injection in the login form": "sql_injection",
            "Stored XSS in comments": "xss",
            "SSRF via image fetch": "ssrf",
            "LFI in download parameter": "lfi",
            "Remote code execution via plugin": "rce",
            "Privilege escalation through sudo": "privesc",
            "Plaintext credential storage": "credential",
            "Kerberoastable service account": "kerberoast",
            "SMB signing not required": "smb",
            "JWT alg=none accepted": "jwt",
            "Unrestricted file upload": "upload",
            "Insecure deserialization of cookies": "deserialization",
            "XXE in document import": "xxe",
            "SSTI in email template": "ssti",
            "IDOR on invoice endpoint": "idor",
            "CSRF on password change": "csrf",
            "Open redirect after login": "open_redirect",
            "Weak crypto: MD5 password hashing": "weak_crypto",
            "Hardcoded secret in source": "hardcoded_secret",
            "Exported component exposes data": "exported_component",
            "Cleartext traffic to API": "cleartext",
            "Debuggable release build": "debuggable",
        }
        for text, expected_key in cases.items():
            with self.subTest(text=text):
                results = mapping.map_finding(text)
                self.assertIn(expected_key, [r["key"] for r in results])
                for entry in results:
                    self._assert_entry_shape(entry)

    def test_no_match_and_unknown_keys(self):
        self.assertEqual(mapping.map_finding("Routine maintenance window"), [])
        with self.assertRaises(ValueError):
            mapping.map_checklist("unknown")
        with self.assertRaises(ValueError):
            mapping.map_playbook("unknown")

    def test_annotate_and_markdown(self):
        annotated = mapping.annotate_checklists(WEB_CHECKLISTS)
        self.assertIn("mapping", annotated["sqli"])
        self.assertEqual(annotated["sqli"]["mapping"]["cwe"][0]["id"], "CWE-89")
        self.assertNotIn("mapping", WEB_CHECKLISTS["sqli"])  # input untouched
        markdown = mapping.mapping_markdown(
            [mapping.map_checklist("sqli"), mapping.map_playbook("adcs")])
        self.assertIn("CWE-89", markdown)
        self.assertIn("T1649", markdown)
        self.assertIn("Remediation:", markdown)
        json.dumps(annotated)


if __name__ == "__main__":
    unittest.main()
