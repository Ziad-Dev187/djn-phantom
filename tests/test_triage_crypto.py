import base64
import io
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom.crypto_lab import (decode_chain, factorize, hash_id, jwt_decode,
                                    rsa_decrypt, xor_bruteforce, xor_with_key)
from djn_phantom.triage import entropy, triage_bytes


class TriageTests(unittest.TestCase):
    def test_png_with_embedded_zip_and_flag(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("inner.txt", "hello")
        data = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 +
                b"comment flag{hidden_in_png} https://example.com/x admin@example.com " +
                buf.getvalue())
        result = triage_bytes(data, "chal.png")
        self.assertEqual(result["type"], "PNG image")
        self.assertEqual(result["suggested_category"], "forensics")
        self.assertIn("flag{hidden_in_png}", result["possible_flags"])
        self.assertIn("https://example.com/x", result["urls"])
        self.assertIn("admin@example.com", result["emails"])
        self.assertTrue(any(e["type"] == "ZIP archive" for e in result["embedded"]))
        self.assertEqual(len(result["sha256"]), 64)

    def test_apk_detection_and_entropy(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"<manifest/>")
            zf.writestr("classes.dex", b"dex\n035\x00")
        result = triage_bytes(buf.getvalue(), "app.apk")
        self.assertEqual(result["type"], "Android APK")
        self.assertEqual(result["suggested_category"], "mobile")
        self.assertAlmostEqual(entropy(b"\x00" * 100), 0.0)
        self.assertGreater(entropy(bytes(range(256))), 7.9)


class CryptoTests(unittest.TestCase):
    def test_decode_chain_base64_hex(self):
        inner = b"flag{layered_decoding}"
        encoded = base64.b64encode(inner.hex().encode()).decode()
        result = decode_chain(encoded)
        self.assertEqual(result["result"], "flag{layered_decoding}")
        self.assertTrue(result["flag_found"])
        self.assertEqual([s["method"] for s in result["steps"]], ["base64", "hex"])

    def test_decode_rot13_and_caesar(self):
        self.assertEqual(decode_chain("synt{ebg13_jbexf}")["result"],
                         "flag{rot13_works}")
        result = decode_chain("Khoor zruog, wklv lv d whvw phvvdjh iru brx")
        self.assertIn("Hello world", result["result"])

    def test_hash_id(self):
        result = hash_id("5d41402abc4b2a76b9719d911017c592")
        names = [c["name"] for c in result["candidates"]]
        self.assertIn("MD5", names)
        self.assertIn("NTLM", names)
        bcrypt = hash_id("$2b$12$abcdefghijklmnopqrstuuVzvXJq0J0J0J0J0J0J0J0J0J0J0")
        self.assertEqual(bcrypt["candidates"][0]["name"], "bcrypt")

    def test_xor_bruteforce(self):
        cipher = xor_with_key(b"flag{xor_single_byte_key}", b"K")
        results = xor_bruteforce(cipher)
        self.assertEqual(results[0]["result"], "flag{xor_single_byte_key}")
        self.assertEqual(results[0]["key"], ord("K"))

    def test_rsa_factoring_and_small_exponent(self):
        p, q, e = 61, 53, 17
        n = p * q
        m = 65
        c = pow(m, e, n)
        result = rsa_decrypt(n, e, c)
        self.assertEqual(result["m"], m)
        # Larger semiprime via Pollard rho
        p2, q2 = 1000003, 999983
        n2, e2, m2 = p2 * q2, 65537, 424242
        result2 = rsa_decrypt(n2, e2, pow(m2, e2, n2))
        self.assertEqual(result2["m"], m2)
        self.assertEqual(factorize(2 * 3 * 5 * 7 * 11), [2, 3, 5, 7, 11])
        # Small exponent, no wraparound
        result3 = rsa_decrypt(10**30, 3, pow(12345, 3))
        self.assertEqual(result3["m"], 12345)

    def test_jwt_decode(self):
        def b64(obj):
            import json
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
        token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'user': 'admin', 'exp': 1})}."
        result = jwt_decode(token)
        self.assertEqual(result["payload"]["user"], "admin")
        self.assertTrue(result["expired"])
        self.assertTrue(any("alg=none" in w for w in result["warnings"]))
        with self.assertRaises(ValueError):
            jwt_decode("not-a-jwt")


if __name__ == "__main__":
    unittest.main()
