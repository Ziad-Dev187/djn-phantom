import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom.apk import analyze_apk_bytes, parse_axml, report_markdown


def build_axml() -> bytes:
    """Build a minimal binary AndroidManifest.xml (UTF-8 string pool)."""
    strings: list[str] = []

    def idx(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    # (tag, [(attr, value, type)]) type: str/int/bool
    elements = [
        ("manifest", [("package", "com.example.ctf", "str"),
                      ("versionName", "1.2", "str"), ("versionCode", 7, "int")]),
        ("uses-sdk", [("minSdkVersion", 21, "int"), ("targetSdkVersion", 34, "int")]),
        ("uses-permission", [("name", "android.permission.INTERNET", "str")]),
        ("uses-permission", [("name", "android.permission.READ_SMS", "str")]),
        ("application", [("debuggable", True, "bool"), ("allowBackup", True, "bool"),
                         ("usesCleartextTraffic", True, "bool")]),
        ("activity", [("name", ".MainActivity", "str"), ("exported", True, "bool")]),
        ("provider", [("name", ".DataProvider", "str"), ("exported", True, "bool"),
                      ("authorities", "com.example.ctf.data", "str")]),
        ("service", [("name", ".SyncService", "str"), ("exported", False, "bool")]),
    ]
    for tag, attrs in elements:
        idx(tag)
        for name, value, _ in attrs:
            idx(name)
            if isinstance(value, str):
                idx(value)

    # String pool chunk
    offsets, blob = [], b""
    for s in strings:
        offsets.append(len(blob))
        encoded = s.encode("utf-8")
        blob += bytes([len(s), len(encoded)]) + encoded + b"\x00"
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(blob)
    pool_size += (-pool_size) % 4
    pool = struct.pack("<HHI", 0x0001, 28, pool_size)
    pool += struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0)
    pool += b"".join(struct.pack("<I", o) for o in offsets)
    pool += blob
    pool += b"\x00" * (pool_size - len(pool))

    chunks = b""
    for tag, attrs in elements:
        size = 36 + 20 * len(attrs)
        chunk = struct.pack("<HHI", 0x0102, 16, size)
        chunk += struct.pack("<II", 0, 0xFFFFFFFF)          # line, comment
        chunk += struct.pack("<II", 0xFFFFFFFF, idx(tag))   # ns, name
        chunk += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
        for name, value, kind in attrs:
            if kind == "str":
                raw, dtype, data = idx(value), 0x03, idx(value)
            elif kind == "bool":
                raw, dtype, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if value else 0
            else:
                raw, dtype, data = 0xFFFFFFFF, 0x10, int(value)
            chunk += struct.pack("<IIIHBBI", 0xFFFFFFFF, idx(name), raw, 8, 0, dtype, data)
        chunks += chunk

    total = 8 + len(pool) + len(chunks)
    return struct.pack("<II", 0x00080003, total) + pool + chunks


def build_fake_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_axml())
        zf.writestr("classes.dex",
                    b"dex\n035\x00" + b"\x00" * 64 +
                    b"https://api.example.com/v1/login api_key=supersecretvalue123 "
                    b"flag{apk_string_found} admin@example.com")
        zf.writestr("classes2.dex", b"dex\n035\x00" + b"\x00" * 32)
        zf.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"app_name DjnTest")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("lib/armeabi-v7a/libnative.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("META-INF/CERT.RSA", b"fake-cert")
        zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        zf.writestr("assets/config.json",
                    b'{"endpoint": "http://insecure.example.com/api"}')
    return buf.getvalue()


class ApkTests(unittest.TestCase):
    def test_axml_parser(self):
        manifest = parse_axml(build_axml())
        self.assertEqual(manifest["package"], "com.example.ctf")
        self.assertEqual(manifest["sdk"], {"min": "21", "target": "34"})
        self.assertIn("android.permission.READ_SMS", manifest["permissions"])
        self.assertEqual(manifest["application"]["debuggable"], "true")
        names = {c["name"] for c in manifest["components"]}
        self.assertIn(".MainActivity", names)
        self.assertIn(".DataProvider", names)

    def test_full_autopsy(self):
        analysis = analyze_apk_bytes(build_fake_apk(), "test.apk")
        self.assertEqual(analysis["framework"], "Native (Java/Kotlin)")
        self.assertEqual(analysis["dex_files"], ["classes.dex", "classes2.dex"])
        self.assertEqual(analysis["architectures"], ["arm64-v8a", "armeabi-v7a"])
        self.assertIn("META-INF/CERT.RSA", analysis["certificates"])
        self.assertIn("https://api.example.com/v1/login", analysis["urls"])
        self.assertIn("flag{apk_string_found}", analysis["possible_flags"])
        self.assertTrue(analysis["secrets"])
        titles = [f["title"] for f in analysis["findings"]]
        self.assertIn("Application is debuggable", titles)
        self.assertTrue(any("Exported provider" in t for t in titles))
        report = report_markdown(analysis)
        self.assertIn("com.example.ctf", report)
        self.assertIn("android.permission.READ_SMS", report)
        redacted = report_markdown(analysis, redact=True)
        self.assertNotIn("supersecretvalue123", redacted)

    def test_flutter_detection_and_bad_archive(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_axml())
            zf.writestr("classes.dex", b"dex\n035\x00")
            zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF")
            zf.writestr("assets/flutter_assets/AssetManifest.json", b"{}")
        self.assertEqual(analyze_apk_bytes(buf.getvalue())["framework"], "Flutter")
        with self.assertRaises(ValueError):
            analyze_apk_bytes(b"not a zip at all")


if __name__ == "__main__":
    unittest.main()
