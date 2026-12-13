"""Dynamic APK lab: tool detection, Frida/objection templates, repack plan.

Nothing runs automatically. Templates are presented for review; execution
goes through the safe allowlisted runner after explicit confirmation, and
only against an emulator or a device the user owns.
"""
from __future__ import annotations

import re
import shlex
import shutil

from . import runner as runner_mod

TOOLS = {
    "adb": "sudo apt install -y adb",
    "frida": "pipx install frida-tools",
    "frida-ps": "pipx install frida-tools",
    "objection": "pipx install objection",
    "apktool": "sudo apt install -y apktool",
    "zipalign": "sudo apt install -y zipalign",
    "apksigner": "sudo apt install -y apksigner",
    "jadx": "sudo apt install -y jadx",
    "aapt2": "sudo apt install -y aapt",
}

FRIDA_SCRIPTS = {
    "ssl_pinning_bypass": """// SSL pinning bypass for laboratory applications only.
Java.perform(function () {
  var TrustManager = Java.registerClass({
    name: 'com.djnphantom.TrustAll',
    implements: [Java.use('javax.net.ssl.X509TrustManager')],
    methods: {
      checkClientTrusted: function () {},
      checkServerTrusted: function () {},
      getAcceptedIssuers: function () { return []; }
    }
  });
  var SSLContext = Java.use('javax.net.ssl.SSLContext');
  SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;',
    '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
    .implementation = function (km, tm, sr) {
      this.init(km, [TrustManager.$new()], sr);
    };
  console.log('[phantom] trust manager replaced');
});""",
    "root_detection_bypass": """// Root-detection bypass for laboratory applications only.
Java.perform(function () {
  var File = Java.use('java.io.File');
  File.exists.implementation = function () {
    var path = this.getAbsolutePath();
    if (path.indexOf('su') !== -1 || path.indexOf('magisk') !== -1) {
      return false;
    }
    return this.exists();
  };
  console.log('[phantom] root file checks neutralised');
});""",
    "crypto_hooks": """// Observe symmetric cryptography calls in a laboratory application.
Java.perform(function () {
  var Cipher = Java.use('javax.crypto.Cipher');
  Cipher.doFinal.overload('[B').implementation = function (input) {
    console.log('[phantom] Cipher ' + this.getAlgorithm() +
                ' input length ' + input.length);
    return this.doFinal(input);
  };
  var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
  SecretKeySpec.$init.overload('[B', 'java.lang.String')
    .implementation = function (key, algorithm) {
      console.log('[phantom] key material for ' + algorithm +
                  ' (' + key.length + ' bytes)');
      return this.$init(key, algorithm);
    };
});""",
}


def detect_tools(which=shutil.which) -> list[dict]:
    return [{"tool": name, "path": which(name),
             "installed": bool(which(name)), "install_command": cmd}
            for name, cmd in TOOLS.items()]


def _check_package(package: str) -> str:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
                        package or ""):
        raise ValueError("Invalid Android package name.")
    return package


def command_templates(apk_path: str = "app.apk",
                      package: str = "com.example.app") -> dict:
    package = _check_package(package)
    apk = shlex.quote(apk_path or "app.apk")
    return {
        "install": f"adb install -r {apk}",
        "devices": "adb devices",
        "logcat": f"adb logcat --pid=$(adb shell pidof -s {package})",
        "launch": f"adb shell monkey -p {package} -c android.intent.category.LAUNCHER 1",
        "frida_list": "frida-ps -Uai",
        "frida_spawn": f"frida -U -f {package} -l hook.js",
        "objection": f"objection -g {package} explore",
        "jadx": f"jadx -d jadx-out {apk}",
        "apktool_decode": f"apktool d {apk} -o apktool-out",
        "data_dir": f"adb shell run-as {package} ls -la",
        "shared_prefs": f"adb shell run-as {package} cat shared_prefs/*.xml",
        "note": "Run only against an emulator or a device you own, with an "
                "application you are authorised to test.",
    }


def repack_plan(apk_path: str = "app.apk", workdir: str = "apktool-out",
                keystore: str = "phantom.keystore", alias: str = "phantom") -> dict:
    apk = shlex.quote(apk_path or "app.apk")
    work = shlex.quote(workdir)
    steps = [
        {"step": "Decode resources and manifest",
         "command": f"apktool d {apk} -o {work}"},
        {"step": "Patch AndroidManifest.xml (debuggable, cleartext policy)",
         "command": "Apply the manifest patch in this module, then review the diff."},
        {"step": "Rebuild the package",
         "command": f"apktool b {work} -o rebuilt.apk"},
        {"step": "Align the package",
         "command": "zipalign -f -p 4 rebuilt.apk aligned.apk"},
        {"step": "Create a signing key (once, your own key)",
         "command": f"keytool -genkeypair -keystore {shlex.quote(keystore)} "
                    f"-alias {shlex.quote(alias)} -keyalg RSA -keysize 2048 "
                    "-validity 3650"},
        {"step": "Sign with your key",
         "command": f"apksigner sign --ks {shlex.quote(keystore)} "
                    "--out signed.apk aligned.apk"},
        {"step": "Verify the signature",
         "command": "apksigner verify --verbose signed.apk"},
        {"step": "Install on your emulator or device",
         "command": "adb install -r signed.apk"},
    ]
    return {"steps": steps,
            "warning": "A re-signed package cannot update the original "
                       "installation; uninstall the original first on your "
                       "test device. Never distribute a modified package "
                       "as the original application."}


def patch_manifest_text(xml_text: str, debuggable: bool = True,
                        cleartext: bool = False) -> str:
    """Patch a decoded (plain XML) AndroidManifest for laboratory use."""
    text = xml_text or ""
    if "<application" not in text:
        raise ValueError("No <application> element found in the manifest.")
    def set_attr(source: str, attr: str, value: str) -> str:
        pattern = re.compile(r"(android:" + attr + r"\s*=\s*\")[^\"]*(\")")
        if pattern.search(source):
            return pattern.sub(r"\g<1>" + value + r"\g<2>", source, count=1)
        return source.replace("<application",
                              f'<application android:{attr}="{value}"', 1)
    text = set_attr(text, "debuggable", "true" if debuggable else "false")
    text = set_attr(text, "usesCleartextTraffic",
                    "true" if cleartext else "false")
    return text


def network_security_config(allow_cleartext: bool = False,
                            trust_user_certs: bool = True) -> str:
    clear = "true" if allow_cleartext else "false"
    user = ('<certificates src="user" />' if trust_user_certs else "")
    return ('<?xml version="1.0" encoding="utf-8"?>\n'
            '<network-security-config>\n'
            f'  <base-config cleartextTrafficPermitted="{clear}">\n'
            '    <trust-anchors>\n'
            '      <certificates src="system" />\n'
            f'      {user}\n'
            '    </trust-anchors>\n'
            '  </base-config>\n'
            '</network-security-config>\n')


def run_template(argv: list[str], confirm: bool = False, timeout: int = 120,
                 store=None, challenge_id: int | None = None) -> dict:
    """Execute one reviewed command through the safe allowlisted gate."""
    return runner_mod.run_allowlisted(
        argv, confirm=confirm, timeout=timeout, store=store,
        challenge_id=challenge_id)
