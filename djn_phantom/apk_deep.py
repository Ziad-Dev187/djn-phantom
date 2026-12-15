"""Deeper dynamic APK automation: emulator/device orchestration, automated
UI exploration, memory-string templates and application-data extraction.

Every device action is an argv list for the safe allowlisted gate and
requires explicit confirmation. Parsers for adb, uiautomator and logcat
output are pure functions, testable without a device. Use only on an
emulator or a device you own, with an application you are authorised
to test.
"""
from __future__ import annotations

import re
import shlex
import xml.etree.ElementTree as ET

from .apk_dynamic import _check_package
from . import runner as runner_mod

_FLAG = re.compile(r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}")
_URL = re.compile(r"https?://[^\s\"'<>]+")

MEMORY_STRINGS_SCRIPT = """// Memory string scan for a laboratory application (Frida).
// Enumerates readable ranges and reports flag-like and URL-like strings.
function scan() {
  var flagPattern = /[A-Za-z0-9_]+\\{[^\\s{}]{3,200}\\}/g;
  var urlPattern = /https?:\\/\\/[^\\s"'<>]+/g;
  Process.enumerateRanges('r--').forEach(function (range) {
    try {
      var text = range.base.readUtf8String(Math.min(range.size, 1048576));
      if (!text) { return; }
      (text.match(flagPattern) || []).forEach(function (hit) {
        console.log('[phantom][flag] ' + hit);
      });
      (text.match(urlPattern) || []).forEach(function (hit) {
        console.log('[phantom][url] ' + hit);
      });
    } catch (e) { /* unreadable range: skip */ }
  });
  console.log('[phantom] memory scan complete');
}
setTimeout(scan, 1000);
"""


def _serial_args(serial: str) -> list[str]:
    serial = (serial or "").strip()
    if not serial:
        return []
    if not re.fullmatch(r"[A-Za-z0-9._:\-]+", serial):
        raise ValueError("Invalid device serial.")
    return ["-s", serial]


def emulator_plan(avd: str = "", apk_path: str = "app.apk",
                  package: str = "com.example.app",
                  serial: str = "") -> dict:
    """Ordered orchestration steps. Emulator launch is a template (the
    emulator binary is not on the safe-gate allowlist); adb steps are
    argv lists for the gate."""
    package = _check_package(package)
    s = _serial_args(serial)
    avd = (avd or "").strip()
    if avd and not re.fullmatch(r"[A-Za-z0-9._\- ]+", avd):
        raise ValueError("Invalid AVD name.")
    steps = [
        {"step": "List available emulators (template)",
         "command": "emulator -list-avds", "argv": None},
        {"step": "Start the emulator without a snapshot (template)",
         "command": f"emulator -avd {shlex.quote(avd or '<avd-name>')} "
                    "-no-snapshot-load -wipe-data",
         "argv": None,
         "warning": "-wipe-data erases the emulator image. Use a "
                    "dedicated laboratory AVD."},
        {"step": "Wait for the device",
         "command": "adb " + " ".join(s + ["wait-for-device"]),
         "argv": ["adb", *s, "wait-for-device"]},
        {"step": "List connected devices",
         "command": "adb devices -l", "argv": ["adb", "devices", "-l"]},
        {"step": "Install the package",
         "command": f"adb {' '.join(s)} install -r {shlex.quote(apk_path)}".strip(),
         "argv": ["adb", *s, "install", "-r", apk_path]},
        {"step": "Launch the application",
         "command": f"adb shell monkey -p {package} "
                    "-c android.intent.category.LAUNCHER 1",
         "argv": ["adb", *s, "shell", "monkey", "-p", package,
                  "-c", "android.intent.category.LAUNCHER", "1"]},
        {"step": "Capture a screenshot (binary output; save deliberately)",
         "command": "adb exec-out screencap -p > screenshot.png",
         "argv": ["adb", *s, "exec-out", "screencap", "-p"]},
        {"step": "Dump the UI hierarchy",
         "command": "adb shell uiautomator dump /sdcard/window_dump.xml "
                    "&& adb shell cat /sdcard/window_dump.xml",
         "argv": ["adb", *s, "shell", "cat", "/sdcard/window_dump.xml"]},
        {"step": "Capture recent logcat (bounded)",
         "command": "adb logcat -d -t 500",
         "argv": ["adb", *s, "logcat", "-d", "-t", "500"]},
    ]
    return {"package": package, "apk_path": apk_path, "serial": serial,
            "steps": steps,
            "note": "Confirm each step before execution. Emulator or "
                    "owned device only."}


def data_extraction_plan(package: str = "com.example.app",
                         serial: str = "") -> dict:
    package = _check_package(package)
    s = _serial_args(serial)
    base = ["adb", *s, "shell", "run-as", package]
    steps = [
        {"step": "List the application data directory",
         "argv": [*base, "ls", "-la"]},
        {"step": "List shared preferences",
         "argv": [*base, "ls", "-la", "shared_prefs"]},
        {"step": "List databases",
         "argv": [*base, "ls", "-la", "databases"]},
        {"step": "List files directory",
         "argv": [*base, "ls", "-la", "files"]},
        {"step": "Read a shared-preferences file (replace the name)",
         "argv": [*base, "cat", "shared_prefs/<name>.xml"]},
    ]
    for step in steps:
        step["command"] = " ".join(shlex.quote(a) for a in step["argv"])
    return {"package": package, "steps": steps,
            "note": "These steps run through adb shell, which the "
                "execution gate refuses; they are copy-ready "
                "templates for your own terminal. run-as works only "
                "for debuggable applications. "
                    "Extracted data may contain credentials; store it "
                    "as loot so it is encrypted at rest."}


def frida_memory_plan(package: str = "com.example.app") -> dict:
    package = _check_package(package)
    return {
        "package": package,
        "script": MEMORY_STRINGS_SCRIPT,
        "commands": [
            f"frida -U -f {package} -l memory-strings.js",
            f"frida -U -n {package} -l memory-strings.js",
        ],
        "note": "Save the script as memory-strings.js and run it against "
                "a laboratory application on an emulator or owned device.",
    }


def parse_adb_devices(output: str) -> list[dict]:
    devices = []
    for line in (output or "").splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        entry = {"serial": parts[0], "state": parts[1],
                 "model": "", "product": "", "device": ""}
        for token in parts[2:]:
            for key in ("model", "product", "device"):
                if token.startswith(key + ":"):
                    entry[key] = token.split(":", 1)[1]
        entry["emulator"] = entry["serial"].startswith("emulator-")
        entry["ready"] = entry["state"] == "device"
        devices.append(entry)
    return devices


def parse_ui_dump(xml_text: str) -> dict:
    """Parse a uiautomator hierarchy dump into a screen summary with
    suggested taps for clickable, labelled elements."""
    try:
        root = ET.fromstring(xml_text or "")
    except ET.ParseError as exc:
        raise ValueError(f"Invalid uiautomator XML: {exc}") from exc
    elements = []
    for node in root.iter("node"):
        bounds = node.get("bounds", "")
        match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
        centre = None
        if match:
            x1, y1, x2, y2 = (int(v) for v in match.groups())
            centre = {"x": (x1 + x2) // 2, "y": (y1 + y2) // 2}
        entry = {
            "text": node.get("text", ""),
            "resource_id": node.get("resource-id", ""),
            "class": node.get("class", ""),
            "package": node.get("package", ""),
            "content_desc": node.get("content-desc", ""),
            "clickable": node.get("clickable") == "true",
            "enabled": node.get("enabled") == "true",
            "bounds": bounds,
            "centre": centre,
        }
        if entry["text"] or entry["content_desc"] or entry["clickable"]:
            elements.append(entry)
    texts = sorted({e["text"] for e in elements if e["text"]})
    suggested = []
    for entry in elements:
        label = entry["text"] or entry["content_desc"]
        if entry["clickable"] and entry["enabled"] and label and entry["centre"]:
            suggested.append({
                "label": label,
                "resource_id": entry["resource_id"],
                "tap_command": f"adb shell input tap {entry['centre']['x']} "
                               f"{entry['centre']['y']}",
                "argv": ["adb", "shell", "input", "tap",
                         str(entry["centre"]["x"]), str(entry["centre"]["y"])],
            })
    return {
        "element_count": len(elements),
        "texts": texts,
        "elements": elements,
        "suggested_taps": suggested,
        "possible_flags": sorted(set(_FLAG.findall(xml_text or ""))),
        "note": "Suggested taps are proposals. Confirm each one before "
                "execution through the safe gate.",
    }


def analyse_logcat(output: str, package: str = "") -> dict:
    lines = (output or "").splitlines()
    errors = [line for line in lines
              if re.search(r"\b(E|F)/|AndroidRuntime|FATAL|Exception",
                           line)][:50]
    relevant = [line for line in lines
                if package and package in line][:100] if package else []
    return {
        "line_count": len(lines),
        "possible_flags": sorted(set(_FLAG.findall(output or ""))),
        "urls": sorted(set(_URL.findall(output or "")))[:50],
        "errors": errors,
        "package_lines": relevant,
    }


def analyse_memory_strings(output: str) -> dict:
    return {
        "possible_flags": sorted(set(_FLAG.findall(output or ""))),
        "urls": sorted(set(_URL.findall(output or "")))[:50],
        "line_count": len((output or "").splitlines()),
    }


def execute_step(argv: list[str], confirm: bool = False, timeout: int = 60,
                 store=None, challenge_id: int | None = None,
                 runner_fn=None) -> dict:
    """Run one reviewed device step through the safe allowlisted gate."""
    if not confirm:
        raise ValueError("Device steps require explicit confirmation.")
    if not argv or argv[0] not in ("adb", "frida", "frida-ps", "objection"):
        raise ValueError("Only adb/frida/objection device steps may run "
                         "through this gate.")
    if runner_fn is not None:
        return runner_fn(argv)
    return runner_mod.run_allowlisted(
        argv, confirm=True, timeout=max(1, min(int(timeout or 60), 300)),
        store=store, challenge_id=challenge_id)
