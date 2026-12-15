import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom import runner


class RunnerFlagPolicyTests(unittest.TestCase):
    def assertBlocked(self, argv):
        with self.assertRaises(ValueError, msg=" ".join(argv)):
            runner.validate_argv(argv)

    def assertAllowed(self, argv):
        self.assertEqual(runner.validate_argv(argv), argv)

    def test_file_writing_and_code_loading_flags_are_blocked(self):
        blocked = [
            # curl: combined short flags, header dump, trace, upload,
            # config file, and the plain output forms.
            ["curl", "-fsSLo", "out", "http://127.0.0.1/"],
            ["curl", "-sO", "http://127.0.0.1/x"],
            ["curl", "-o", "out", "http://127.0.0.1/"],
            ["curl", "--output", "out", "http://127.0.0.1/"],
            ["curl", "-D", "headers.txt", "http://127.0.0.1/"],
            ["curl", "--trace", "trace.txt", "http://127.0.0.1/"],
            ["curl", "-T", "/etc/passwd", "http://127.0.0.1/"],
            ["curl", "-K", "curl.cfg", "http://127.0.0.1/"],
            ["curl", "-d", "@/etc/passwd", "http://127.0.0.1/"],
            ["curl", "-F", "file=@/etc/passwd", "http://127.0.0.1/"],
            ["curl", "-F", "file=</etc/passwd", "http://127.0.0.1/"],
            ["curl", "file:///etc/passwd"],
            # Packet capture, decompiler output, firmware extraction.
            ["tshark", "-w", "x.pcap"],
            ["jadx", "-d", "out-dir", "app.apk"],
            ["jadx", "app.apk"],
            ["binwalk", "-e", "firmware.bin"],
            ["binwalk", "--extract", "firmware.bin"],
            # Cracking session and potfile paths.
            ["hashcat", "--potfile-path", "pot.txt", "hash.txt",
             "words.txt"],
            ["hashcat", "-o", "cracked.txt", "hash.txt", "words.txt"],
            ["john", "--session=work", "hash.txt"],
            # Arbitrary code through the tool itself.
            ["sqlmap", "--eval", "import os", "-u", "http://127.0.0.1/"],
            ["sqlmap", "--os-shell", "-u", "http://127.0.0.1/"],
            ["nmap", "--script", "/tmp/evil.nse", "127.0.0.1"],
            ["nmap", "--script=../evil.nse", "127.0.0.1"],
            ["smbclient", "-c", "!id", "//127.0.0.1/share"],
            ["adb", "shell", "id"],
            ["adb", "push", "local.txt", "/sdcard/local.txt"],
            ["frida", "-l", "hook.js", "-U", "-f", "com.example.app"],
            ["frida", "-e", "Java.perform(function(){})", "-U",
             "-f", "com.example.app"],
            # Output positional and write-mode tools.
            ["tesseract", "in.png", "out"],
            ["zipalign", "-v", "4", "app.apk"],
            ["unsquashfs", "rootfs.squashfs"],
            ["apktool", "d", "app.apk"],
            ["objection", "-g", "com.example.app", "explore"],
            ["exiftool", "-Comment=changed", "photo.jpg"],
            ["exiftool", "-o", "copy.jpg", "photo.jpg"],
            # Unknown flags are rejected by default, known tool or not.
            ["curl", "--frobnicate", "http://127.0.0.1/"],
            ["nmap", "--frobnicate", "127.0.0.1"],
            ["strings", "--frobnicate", "file.bin"],
            ["file", "-C", "-m", "magic"],
            ["nuclei", "-code", "-u", "http://127.0.0.1/"],
        ]
        for argv in blocked:
            with self.subTest(argv=argv):
                self.assertBlocked(argv)

    def test_legitimate_commands_still_pass(self):
        allowed = [
            ["strings", "-o", "file.bin"],
            ["strings", "-a", "-n", "6", "file.bin"],
            ["nmap", "-sV", "-sC", "10.0.0.1"],
            ["nmap", "-p-", "--min-rate", "1000", "10.0.0.1"],
            ["nmap", "--script", "default", "10.0.0.1"],
            ["curl", "-i", "https://example.com/"],
            ["curl", "-F", "name=value", "http://127.0.0.1/"],
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "-u", "user:pass", "http://10.0.0.1/"],
            ["ffuf", "-u", "http://10.0.0.1/FUZZ", "-w", "words.txt"],
            ["gobuster", "dir", "-u", "http://10.0.0.1", "-w",
             "words.txt"],
            ["checksec", "--file=./binary"],
            ["exiftool", "-DateTimeOriginal", "photo.jpg"],
            ["dig", "example.com", "ANY"],
            ["hashcat", "-m", "0", "hash.txt", "words.txt",
             "--potfile-disable", "--quiet"],
            ["john", "--wordlist=words.txt", "--format=raw-md5",
             "hash.txt"],
            ["tesseract", "in.png", "stdout", "-l", "eng"],
            ["adb", "devices", "-l"],
            ["adb", "logcat", "-d", "-t", "500"],
            ["smbclient", "-L", "//10.0.0.1", "-U", "user%pass"],
            ["sqlmap", "-u", "http://10.0.0.1/?id=1", "--batch",
             "--dbs"],
            ["tshark", "-r", "x.pcap", "-Y", "http", "-T", "fields",
             "-e", "http.host"],
            ["binwalk", "-B", "firmware.bin"],
            ["zipalign", "-c", "-v", "4", "app.apk"],
            ["apksigner", "verify", "--verbose", "app.apk"],
            ["frida-ps", "-Uai"],
            ["jadx", "--version"],
            ["file", "/etc/hosts"],
        ]
        for argv in allowed:
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    def test_every_allowlisted_tool_has_a_policy(self):
        self.assertEqual(set(runner.TOOL_POLICIES), runner.ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
