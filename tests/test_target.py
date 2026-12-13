import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from djn_phantom.target import (WEB_CHECKLISTS, detect_tools, ffuf_commands,
                                playbook_for_port, recon_commands,
                                reverse_shells, validate_target)


class TargetTests(unittest.TestCase):
    def test_validate_target_rejects_injection(self):
        self.assertEqual(validate_target("10.10.10.3"), "10.10.10.3")
        self.assertEqual(validate_target("box.htb"), "box.htb")
        for bad in ["10.0.0.1; rm -rf /", "$(id)", "a b", "", "http://x", "x|nc"]:
            with self.assertRaises(ValueError):
                validate_target(bad)

    def test_recon_and_playbooks(self):
        recon = recon_commands("10.10.10.3")
        self.assertTrue(any("nmap -p-" in r["command"] for r in recon))
        smb = playbook_for_port(445, "10.10.10.3")
        self.assertEqual(smb["service"], "SMB")
        self.assertTrue(any("smbclient -L //10.10.10.3" in c for c in smb["commands"]))
        unknown = playbook_for_port(31337, "10.10.10.3")
        self.assertEqual(unknown["service"], "Unknown")

    def test_web_checklists_and_ffuf(self):
        for key in ("sqli", "xss", "ssti", "xxe", "ssrf", "lfi", "idor", "upload",
                    "jwt", "api"):
            self.assertIn(key, WEB_CHECKLISTS)
            self.assertTrue(WEB_CHECKLISTS[key]["items"])
        commands = ffuf_commands("http://10.10.10.3")
        self.assertTrue(any("FUZZ" in c["command"] for c in commands))
        with self.assertRaises(ValueError):
            ffuf_commands("ftp://example.com")
        with self.assertRaises(ValueError):
            ffuf_commands("http://x;id")

    def test_reverse_shells_and_tools(self):
        shells = reverse_shells("10.10.14.5", 4444)
        self.assertTrue(any("/dev/tcp/10.10.14.5/4444" in s["command"] for s in shells))
        with self.assertRaises(ValueError):
            reverse_shells("10.10.14.5", 70000)
        tools = detect_tools()
        self.assertTrue(any(t["name"] == "nmap" for t in tools))
        for tool in tools:
            if not tool["installed"]:
                self.assertIn("apt install", tool["install_command"])


if __name__ == "__main__":
    unittest.main()
