"""AI hint ladder: graduated hints that never reveal the flag.

An OpenAI-compatible provider can be configured with the user's own API
key (stored encrypted in the vault). Without a key, a rule-based offline
ladder answers from the challenge category. No file content is sent
without explicit consent in the interface.
"""
from __future__ import annotations

import json
import re
import urllib.request

DEFAULT_ENDPOINT = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
_FLAG_LIKE = re.compile(r"[A-Za-z0-9_]+\{[^\s{}]{3,200}\}")

_OFFLINE = {
    "web": [
        "Enumerate before exploiting: robots.txt, sitemap, page source, "
        "JavaScript bundles and response headers.",
        "Map every input and identifier. Check whether changing an object "
        "id or a role parameter changes what the server returns.",
        "Test one input class at a time with the Web Lab checklists: "
        "injection, template rendering, file paths, upload handling.",
    ],
    "crypto": [
        "Identify the construction first: encoding, classical cipher, "
        "hash, or public-key parameters.",
        "Look for small parameters, reused nonces or keys, and textbook "
        "RSA without padding.",
        "Use the Crypto Lab decoders and RSA assistant on the exact values; "
        "factor small moduli and check small exponents.",
    ],
    "encoding": [
        "Count the layers: alphabets and padding characters identify each "
        "encoding.",
        "Decode from the outside in and re-examine the output after every "
        "layer instead of guessing the final form.",
        "The chained decoder and solver recipes automate layer peeling.",
    ],
    "forensics": [
        "Start with file type, strings and metadata before deep carving.",
        "Check embedded files, alternate streams, deleted entries and "
        "timestamps that disagree with the rest.",
        "Build a timeline and correlate artefacts instead of reading files "
        "in isolation.",
    ],
    "reverse": [
        "Run strings and check the imports; locate the comparison that "
        "accepts or rejects input.",
        "Identify the check function in a decompiler and note every "
        "transformation applied to the input.",
        "Invert the transformations in reverse order, or use symbolic "
        "execution on the check function.",
    ],
    "pwn": [
        "Record the binary protections first: PIE, NX, canary, RELRO.",
        "Find the exact offset to the saved return address with a cyclic "
        "pattern.",
        "Plan the chain around the protections present, then leak before "
        "you write.",
    ],
    "misc": [
        "Restate the challenge in one sentence and list every artefact "
        "you were given.",
        "Check the obvious containers: metadata, comments, alternate "
        "encodings and hidden files.",
        "Search your past challenges with seen-this-before; CTF techniques "
        "repeat with new packaging.",
    ],
}


def configure(store, api_key: str, endpoint: str = "", model: str = "") -> dict:
    if api_key:
        store.set_secret("ai_api_key", api_key.strip())
    if endpoint:
        store.set_meta("ai_endpoint", endpoint.strip().rstrip("/"))
    if model:
        store.set_meta("ai_model", model.strip())
    return config_status(store)


def config_status(store) -> dict:
    return {"configured": bool(store.get_secret("ai_api_key")),
            "endpoint": store.get_meta("ai_endpoint", DEFAULT_ENDPOINT),
            "model": store.get_meta("ai_model", DEFAULT_MODEL)}


def offline_hint(category: str, level: int) -> str:
    ladder = _OFFLINE.get((category or "misc").lower(), _OFFLINE["misc"])
    level = max(1, min(int(level or 1), 3))
    return ladder[level - 1]


def _scrub(text: str) -> str:
    return _FLAG_LIKE.sub("[flag redacted]", text or "")


def get_hint(store, category: str = "misc", level: int = 1,
             context: str = "", include_context: bool = False,
             opener=None, timeout: int = 30) -> dict:
    level = max(1, min(int(level or 1), 3))
    api_key = store.get_secret("ai_api_key") if store is not None else ""
    if not api_key:
        return {"source": "offline", "level": level,
                "hint": offline_hint(category, level)}
    if context and not include_context:
        raise ValueError("Sending challenge context to the AI provider "
                         "requires explicit consent.")
    endpoint = store.get_meta("ai_endpoint", DEFAULT_ENDPOINT)
    model = store.get_meta("ai_model", DEFAULT_MODEL)
    guidance = {1: "Give only a general direction.",
                2: "Name the specific technique to investigate.",
                3: "Give a concrete next step, but not the solution."}[level]
    prompt = (f"You are assisting with a CTF challenge in the category "
              f"'{category}'. {guidance} Never reveal or guess a flag. "
              f"Answer formally in at most three sentences.")
    if include_context and context:
        prompt += f"\nChallenge context provided by the user:\n{context[:4000]}"
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": "Formal CTF hint assistant."},
                     {"role": "user", "content": prompt}],
        "temperature": 0.3,
    }).encode("utf-8")
    request = urllib.request.Request(
        endpoint + "/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"})
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    text = data["choices"][0]["message"]["content"]
    return {"source": "ai", "level": level, "model": model,
            "hint": _scrub(text.strip())}
