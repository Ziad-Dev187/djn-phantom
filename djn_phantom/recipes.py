"""Solver recipes: ordered operation chains, saved and shared as JSON.

Each step transforms text; the runner reports every intermediate value so
the operator can see exactly where a chain succeeds or fails.
"""
from __future__ import annotations

import base64
import codecs
import json
import re
from urllib.parse import quote, unquote

_FLAG = re.compile(r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}")


def _caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _xor(text: str, key: str) -> str:
    if not key:
        raise ValueError("XOR step requires a key.")
    raw = text.encode("utf-8", "surrogateescape")
    key_bytes = key.encode("utf-8")
    return bytes(b ^ key_bytes[i % len(key_bytes)]
                 for i, b in enumerate(raw)).decode("utf-8", "replace")


_MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
          "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
          "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
          ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
          "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
          "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
          "...--": "3", "....-": "4", ".....": "5", "-....": "6",
          "--...": "7", "---..": "8", "----.": "9"}


def _vigenere(text: str, key: str, decrypt: bool = True) -> str:
    key = [c.lower() for c in (key or "") if c.isalpha()]
    if not key:
        raise ValueError("Vigenere step requires an alphabetic key.")
    out, index = [], 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[index % len(key)]) - 97
            if decrypt:
                shift = -shift
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def _morse_decode(text: str) -> str:
    words = re.split(r"\s*/\s*|\s{3,}", (text or "").strip())
    return " ".join(
        "".join(_MORSE.get(code, "?") for code in word.split())
        for word in words if word.strip())


OPERATIONS = {
    "base64_decode": ("Decode Base64", lambda t, a: base64.b64decode(
        t.strip() + "=" * (-len(t.strip()) % 4)).decode("utf-8", "replace")),
    "base64_encode": ("Encode Base64",
                      lambda t, a: base64.b64encode(t.encode()).decode()),
    "base32_decode": ("Decode Base32", lambda t, a: base64.b32decode(
        t.strip().upper()).decode("utf-8", "replace")),
    "hex_decode": ("Decode hex", lambda t, a: bytes.fromhex(
        re.sub(r"\s+", "", t)).decode("utf-8", "replace")),
    "hex_encode": ("Encode hex", lambda t, a: t.encode().hex()),
    "rot13": ("ROT13", lambda t, a: codecs.encode(t, "rot13")),
    "caesar": ("Caesar shift (arg: shift)",
               lambda t, a: _caesar(t, int(a or 0))),
    "reverse": ("Reverse text", lambda t, a: t[::-1]),
    "xor": ("XOR with key (arg: key)", lambda t, a: _xor(t, a)),
    "url_decode": ("URL decode", lambda t, a: unquote(t)),
    "url_encode": ("URL encode", lambda t, a: quote(t, safe="")),
    "extract_flags": ("Extract flag-like strings",
                      lambda t, a: "\n".join(sorted(set(_FLAG.findall(t))))),
    "regex_extract": ("Regex extract (arg: pattern)",
                      lambda t, a: "\n".join(
                          m if isinstance(m, str) else m[0]
                          for m in re.findall(a, t))),
    "vigenere_decrypt": ("Vigenere decrypt (arg: key)",
                         lambda t, a: _vigenere(t, a, decrypt=True)),
    "vigenere_encrypt": ("Vigenere encrypt (arg: key)",
                         lambda t, a: _vigenere(t, a, decrypt=False)),
    "atbash": ("Atbash", lambda t, a: "".join(
        chr(219 - ord(c)) if "a" <= c <= "z" else
        chr(155 - ord(c)) if "A" <= c <= "Z" else c for c in t)),
    "morse_decode": ("Morse decode", lambda t, a: _morse_decode(t)),
    "strip": ("Strip whitespace", lambda t, a: t.strip()),
    "upper": ("Uppercase", lambda t, a: t.upper()),
    "lower": ("Lowercase", lambda t, a: t.lower()),
}


def list_operations() -> list[dict]:
    return [{"key": key, "label": label}
            for key, (label, _fn) in OPERATIONS.items()]


def validate_steps(steps: list) -> list[dict]:
    if not isinstance(steps, list) or not steps:
        raise ValueError("A recipe needs at least one step.")
    if len(steps) > 50:
        raise ValueError("A recipe is limited to 50 steps.")
    cleaned = []
    for step in steps:
        if isinstance(step, str):
            step = {"op": step, "arg": ""}
        op = step.get("op", "")
        if op not in OPERATIONS:
            raise ValueError(f"Unknown operation: {op}")
        cleaned.append({"op": op, "arg": str(step.get("arg", ""))[:500]})
    return cleaned


def run_recipe(steps: list, text: str) -> dict:
    steps = validate_steps(steps)
    current = text or ""
    trace = []
    for index, step in enumerate(steps):
        label, fn = OPERATIONS[step["op"]]
        try:
            current = fn(current, step["arg"])
            trace.append({"step": index + 1, "op": step["op"],
                          "label": label, "arg": step["arg"],
                          "output": current, "error": ""})
        except Exception as exc:
            trace.append({"step": index + 1, "op": step["op"],
                          "label": label, "arg": step["arg"],
                          "output": current, "error": str(exc)})
            break
    return {"steps": trace, "result": current,
            "flags": sorted(set(_FLAG.findall(current)))}


def save_recipe(store, name: str, steps: list) -> dict:
    name = (name or "").strip()
    if not name:
        raise ValueError("Recipe name is required.")
    steps = validate_steps(steps)
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    store.conn.execute(
        "INSERT INTO recipes(name,steps,created_at,updated_at) VALUES(?,?,?,?)"
        " ON CONFLICT(name) DO UPDATE SET steps=excluded.steps,"
        " updated_at=excluded.updated_at",
        (name, json.dumps(steps), now, now))
    store.conn.commit()
    return {"name": name, "steps": steps}


def list_recipes(store) -> list[dict]:
    rows = store.conn.execute(
        "SELECT name, steps, created_at, updated_at FROM recipes ORDER BY name"
    ).fetchall()
    return [{"name": r[0], "steps": json.loads(r[1]),
             "created_at": r[2], "updated_at": r[3]} for r in rows]


def export_recipe(store, name: str) -> dict:
    for recipe in list_recipes(store):
        if recipe["name"] == name:
            return {"format": "djn-phantom-recipe", "version": 1,
                    "name": recipe["name"], "steps": recipe["steps"]}
    raise ValueError(f"No recipe named '{name}'.")


def import_recipe(store, data: dict) -> dict:
    if not isinstance(data, dict) or data.get("format") != "djn-phantom-recipe":
        raise ValueError("Not a Djn Phantom recipe file.")
    return save_recipe(store, data.get("name", ""), data.get("steps") or [])
