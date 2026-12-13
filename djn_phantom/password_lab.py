"""Password strength analysis and candidate generation for CTF use.

Everything here is local and deterministic: strength estimation, wordlist
mutation, hashcat rule suggestions, username derivation from names, and a
character-level Markov generator trained on supplied samples. Nothing is
sent anywhere and no real credential store is touched.
"""
from __future__ import annotations

import math
import random
import re
import string
from collections import Counter, defaultdict

COMMON_PASSWORDS = {
    "123456", "123456789", "12345", "12345678", "password", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123", "zaq12wsx",
    "dragon", "sunshine", "princess", "letmein", "654321", "monkey",
    "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl",
    "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
    "starwars", "football", "shadow", "michael", "cheese", "computer",
    "killer", "george", "samsung", "asdf", "charlie", "tiger", "matrix",
    "jordan", "jennifer", "hunter", "buster", "soccer", "harley", "batman",
    "andrew", "love", "sunny", "admin", "welcome", "login", "passw0rd",
    "p@ssw0rd", "secret", "egypt", "cairo", "nile", "pharaoh", "ahmed",
    "mohamed", "mohammed", "ali", "omar", "youssef", "khaled", "hassan",
}
_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_LEET = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7",
         "l": "1", "g": "9", "b": "8"}
DEFAULT_POLICY = {
    "min_length": 12, "require_lower": True, "require_upper": True,
    "require_digit": True, "require_symbol": True, "max_length": None,
    "forbid_common": True, "forbid_sequences": True,
}


def _classes(password: str) -> dict:
    return {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(c in string.punctuation for c in password),
        "space": any(c.isspace() for c in password),
        "other": any(not c.isalnum() and c not in string.punctuation
                     and not c.isspace() for c in password),
    }


def _pool_size(classes: dict) -> int:
    pool = 0
    if classes["lower"]:
        pool += 26
    if classes["upper"]:
        pool += 26
    if classes["digit"]:
        pool += 10
    if classes["symbol"]:
        pool += len(string.punctuation)
    if classes["space"]:
        pool += 1
    if classes["other"]:
        pool += 64
    return max(pool, 1)


def _has_sequence(password: str, minimum: int = 4) -> bool:
    lowered = password.lower()
    for row in _KEYBOARD_ROWS + (string.ascii_lowercase, string.digits):
        for direction in (row, row[::-1]):
            for start in range(len(direction) - minimum + 1):
                if direction[start:start + minimum] in lowered:
                    return True
    return False


def _format_seconds(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    units = [("year", 365.25 * 86400), ("day", 86400), ("hour", 3600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1e12:
                return f"{value:.3g} {name}s"
            return f"{value:,.1f} {name}s" if value < 100 else \
                f"{value:,.0f} {name}s"
    return "under a second"


def analyze_password(password: str, policy: dict | None = None) -> dict:
    """Estimate strength and check a password against a policy.

    ``policy`` may override any key of :data:`DEFAULT_POLICY`. The entropy
    estimate starts from the character pool and applies penalties for
    common passwords, keyboard/alphabet sequences, repeats and dates; it is
    an estimate for guidance, not a guarantee.
    """
    password = "" if password is None else str(password)
    effective = {**DEFAULT_POLICY, **(policy or {})}
    classes = _classes(password)
    pool = _pool_size(classes)
    entropy = len(password) * math.log2(pool) if password else 0.0
    issues: list[str] = []
    suggestions: list[str] = []
    lowered = password.lower()
    base = re.sub(r"[^a-z]", "", lowered)
    is_common = lowered in COMMON_PASSWORDS or base in COMMON_PASSWORDS
    has_sequence = _has_sequence(password)
    has_repeat = bool(re.search(r"(.)\1{2,}", password))
    has_date = bool(re.search(r"(19|20)\d{2}", password))
    unique_ratio = len(set(password)) / len(password) if password else 0.0

    if is_common:
        entropy = min(entropy, 12.0)
        issues.append("Password (or its alphabetic base) is in common lists.")
        suggestions.append("Choose something unrelated to dictionary words.")
    if has_sequence:
        entropy *= 0.75
        issues.append("Contains a keyboard or alphabet sequence.")
        suggestions.append("Avoid runs such as 'qwerty', 'abcd' or '1234'.")
    if has_repeat:
        entropy *= 0.85
        issues.append("Contains a repeated character run.")
    if has_date:
        entropy *= 0.9
        issues.append("Contains a year, which attackers try early.")
    if password and unique_ratio < 0.5:
        entropy *= 0.8
        issues.append("Few distinct characters for its length.")
    if len(password) < effective["min_length"]:
        issues.append(
            f"Shorter than the {effective['min_length']}-character minimum.")
        suggestions.append("Length helps more than symbols: use a passphrase.")
    for key, label in (("lower", "lowercase"), ("upper", "uppercase"),
                       ("digit", "digit"), ("symbol", "symbol")):
        if effective.get(f"require_{key}") and not classes[key]:
            issues.append(f"No {label} character.")
            suggestions.append(f"Add a {label} character.")

    entropy = round(max(entropy, 0.0), 1)
    if entropy < 28:
        score, strength = 0, "very weak"
    elif entropy < 45:
        score, strength = 1, "weak"
    elif entropy < 65:
        score, strength = 2, "fair"
    elif entropy < 90:
        score, strength = 3, "strong"
    else:
        score, strength = 4, "very strong"

    checks = {
        "min_length": len(password) >= effective["min_length"],
        "max_length": effective["max_length"] is None
                      or len(password) <= effective["max_length"],
        "lower": classes["lower"] or not effective.get("require_lower"),
        "upper": classes["upper"] or not effective.get("require_upper"),
        "digit": classes["digit"] or not effective.get("require_digit"),
        "symbol": classes["symbol"] or not effective.get("require_symbol"),
        "not_common": not is_common or not effective.get("forbid_common"),
        "no_sequences": not has_sequence
                        or not effective.get("forbid_sequences"),
    }
    guesses = 2 ** entropy
    crack_times = {}
    for label, rate in (("online_throttled", 100 / 3600),
                        ("online_unthrottled", 10),
                        ("offline_slow_hash", 10_000),
                        ("offline_fast_hash", 10_000_000_000)):
        seconds = guesses / 2 / rate if guesses else 0.0
        crack_times[label] = {"guesses_per_second": rate,
                              "seconds": seconds,
                              "display": _format_seconds(seconds)}
    return {
        "length": len(password), "classes": classes, "pool_size": pool,
        "entropy_bits": entropy, "score": score, "strength": strength,
        "is_common": is_common, "has_sequence": has_sequence,
        "has_repeat": has_repeat, "has_date": has_date,
        "unique_characters": len(set(password)),
        "issues": issues, "suggestions": sorted(set(suggestions)),
        "policy": effective, "policy_checks": checks,
        "policy_passed": all(checks.values()),
        "crack_times": crack_times,
    }


def _leet(word: str) -> str:
    return "".join(_LEET.get(c.lower(), c) for c in word)


def mutate_passwords(words, limit: int = 1000) -> list[str]:
    """Deterministically mutate seed words into likely password candidates.

    Order is stable: for each word, case variants, leet, reversal, then
    common suffixes/prefixes. Duplicates are removed, first occurrence wins.
    """
    limit = max(0, int(limit))
    if isinstance(words, str):
        words = re.split(r"[\s,;]+", words)
    seen: set[str] = set()
    output: list[str] = []

    def emit(candidate: str) -> bool:
        if len(output) >= limit:
            return True
        if candidate and candidate not in seen:
            seen.add(candidate)
            output.append(candidate)
        return len(output) >= limit

    suffixes = ("1", "12", "123", "1234", "!", "1!", "123!", "2023", "2024",
                "2025", "2026", "01", "007", "99", "69", "@123", "#1", "*")
    for raw in words or []:
        word = str(raw).strip()
        if not word:
            continue
        bases = [word, word.lower(), word.upper(), word.capitalize(),
                 word.swapcase(), word[::-1], _leet(word),
                 _leet(word.capitalize())]
        for base in bases:
            if emit(base):
                return output
        for base in (word, word.capitalize(), word.lower()):
            for suffix in suffixes:
                if emit(base + suffix):
                    return output
            for prefix in ("!", "@", "#", "123"):
                if emit(prefix + base):
                    return output
        if emit(word + word):
            return output
    return output[:limit]


def hashcat_rules() -> list[str]:
    """Return a compact, high-yield hashcat rule set (one rule per line)."""
    rules = [
        ":", "l", "u", "c", "C", "r", "d", "f", "t", "T0", "T1",
        "sa@", "se3", "si1", "so0", "ss$", "st7", "c sa@", "c se3",
        "$1", "$!", "$1 $!", "$1 $2 $3", "$1 $2 $3 $!", "$0 $0 $7",
        "$2 $0 $2 $4", "$2 $0 $2 $5", "$2 $0 $2 $6", "c $1", "c $1 $!",
        "c $1 $2 $3", "u $1", "u $!", "^!", "^@", "^1 $2 $3",
        "'8", "'10", "'12", "x04", "x06", "D0", "D1", "z1", "Z1",
        "q", "k", "K", "*01", "y1", "Y1", "E", "e1", "l $1 $2 $3 $!",
        "c sa@ $1", "c so0 $!", "l sa@ se3 si1 so0 ss$",
    ]
    # De-duplicate while preserving order.
    return list(dict.fromkeys(rules))


def hashcat_rules_text() -> str:
    """The rule set as a ready-to-save ``.rule`` file body."""
    return "\n".join(hashcat_rules()) + "\n"


def usernames_from_names(names) -> list[str]:
    """Derive likely usernames from full names (or email-like strings)."""
    if isinstance(names, str):
        names = [names]
    seen: set[str] = set()
    output: list[str] = []

    def emit(candidate: str) -> None:
        candidate = re.sub(r"[^a-z0-9._-]", "", candidate.lower())
        candidate = candidate.strip("._-")
        if len(candidate) >= 2 and candidate not in seen:
            seen.add(candidate)
            output.append(candidate)

    for raw in names or []:
        text = str(raw).strip().lower()
        if "@" in text:
            emit(text.split("@", 1)[0])
            text = text.split("@", 1)[0].replace(".", " ").replace("_", " ")
        parts = [p for p in re.split(r"[^a-z]+", text) if p]
        if not parts:
            continue
        first, last = parts[0], parts[-1]
        emit(first)
        if len(parts) > 1:
            emit(last)
            emit(f"{first}.{last}")
            emit(f"{first}_{last}")
            emit(f"{first}{last}")
            emit(f"{first[0]}{last}")
            emit(f"{first[0]}.{last}")
            emit(f"{first}{last[0]}")
            emit(f"{last}.{first}")
            emit(f"{last}{first}")
            emit(f"{last}{first[0]}")
            emit("".join(p[0] for p in parts))
            emit(".".join(parts))
            emit("_".join(parts))
            for digit in ("1", "123"):
                emit(f"{first}.{last}{digit}")
                emit(f"{first[0]}{last}{digit}")
    return output


def markov_generate(training, count: int = 10, seed=None,
                    min_length: int = 6, max_length: int = 16,
                    order: int = 2) -> list[str]:
    """Generate password-like strings from a character Markov chain.

    ``training`` is a list of sample strings (or one whitespace-separated
    string). Generation is deterministic for a given ``seed``. Samples that
    exactly reproduce a training entry are retried a bounded number of
    times so the output is novel where the model allows it.
    """
    if isinstance(training, str):
        samples = [s for s in re.split(r"[\s,;]+", training) if s]
    else:
        samples = [str(s) for s in (training or []) if str(s)]
    if not samples:
        raise ValueError("Training samples are required.")
    count = max(0, int(count))
    order = max(1, min(int(order), 4))
    min_length = max(1, int(min_length))
    max_length = max(min_length, int(max_length))
    transitions: dict[str, Counter] = defaultdict(Counter)
    start, end = "^" * order, "$"
    for sample in samples:
        padded = start + sample + end
        for index in range(len(padded) - order):
            context = padded[index:index + order]
            transitions[context][padded[index + order]] += 1
    rng = random.Random(seed)
    training_set = set(samples)
    output: list[str] = []
    attempts = 0
    while len(output) < count and attempts < count * 200 + 200:
        attempts += 1
        context, chars = start, []
        while len(chars) < max_length:
            counter = transitions.get(context)
            if not counter:
                break
            options = sorted(counter.items())
            total = sum(weight for _char, weight in options)
            pick = rng.randrange(total)
            chosen = options[-1][0]
            for char, weight in options:
                if pick < weight:
                    chosen = char
                    break
                pick -= weight
            if chosen == end:
                break
            chars.append(chosen)
            context = (context + chosen)[-order:]
        candidate = "".join(chars)
        if len(candidate) < min_length:
            continue
        if candidate in training_set and attempts < count * 50:
            continue
        if candidate not in output:
            output.append(candidate)
    return output
