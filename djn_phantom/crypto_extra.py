"""Additional cryptanalysis laboratory: PRNG cloning, ECC and timing.

Covers MT19937 state recovery from 624 consecutive 32-bit outputs, linear
congruential generator recovery (with or without a known modulus), elliptic
curve arithmetic with a small-subgroup confinement demonstration, and a
statistical helper for timing side-channel measurements. Pure standard
library; all inputs are local values supplied by the user.
"""
from __future__ import annotations

import math
import statistics
from collections import defaultdict

_MASK32 = 0xFFFFFFFF


# --------------------------------------------------------------------------
# MT19937
# --------------------------------------------------------------------------

def _untemper(y: int) -> int:
    """Invert the MT19937 tempering transform for one 32-bit output."""
    y &= _MASK32
    # y ^= y >> 18
    y ^= y >> 18
    # y ^= (y << 15) & 0xEFC60000
    y ^= (y << 15) & 0xEFC60000
    # y ^= (y << 7) & 0x9D2C5680  (invert in 7-bit slices)
    value = y
    for _ in range(5):
        value = y ^ ((value << 7) & 0x9D2C5680)
    y = value & _MASK32
    # y ^= y >> 11  (invert in 11-bit slices)
    value = y
    for _ in range(3):
        value = y ^ (value >> 11)
    return value & _MASK32


class MT19937Clone:
    """A cloned MT19937 generator reconstructed from observed outputs."""

    def __init__(self, state: list[int], index: int = 624):
        if len(state) != 624:
            raise ValueError("MT19937 state must contain 624 words.")
        self.state = [int(word) & _MASK32 for word in state]
        self.index = index

    def _twist(self) -> None:
        state = self.state
        for i in range(624):
            x = (state[i] & 0x80000000) + (state[(i + 1) % 624] & 0x7FFFFFFF)
            x_a = x >> 1
            if x % 2:
                x_a ^= 0x9908B0DF
            state[i] = state[(i + 397) % 624] ^ x_a
        self.index = 0

    def next32(self) -> int:
        """Return the next 32-bit output, exactly as the original would."""
        if self.index >= 624:
            self._twist()
        y = self.state[self.index]
        self.index += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & _MASK32

    # Familiar aliases.
    getrandbits32 = next32
    random32 = next32

    def next_outputs(self, count: int = 10) -> list[int]:
        return [self.next32() for _ in range(max(0, int(count)))]


def mt19937_clone(outputs) -> dict:
    """Recover the MT19937 state from 624 consecutive 32-bit outputs.

    Returns a dict with the recovered ``state``, the generator ``index`` and
    a ready-to-use :class:`MT19937Clone` under ``clone``. Use
    :func:`clone_from_outputs` to obtain predicted outputs directly.
    """
    values = [int(value) & _MASK32 for value in (outputs or [])]
    if len(values) < 624:
        raise ValueError(
            f"MT19937 cloning requires 624 consecutive outputs; "
            f"got {len(values)}.")
    state = [_untemper(value) for value in values[:624]]
    clone = MT19937Clone(state, index=624)
    return {"state": state, "index": 624, "recovered_outputs": 624,
            "clone": clone,
            "note": "State recovered by untempering; the next output "
                    "requires a twist, exactly as in the original."}


def clone_from_outputs(outputs, count: int = 10) -> list[int]:
    """Predict the next ``count`` MT19937 outputs after the observed ones.

    If more than 624 outputs are supplied, the surplus is consumed first so
    predictions continue from the end of the observed sequence.
    """
    values = [int(value) & _MASK32 for value in (outputs or [])]
    clone = mt19937_clone(values)["clone"]
    for _ in range(len(values) - 624):
        clone.next32()
    return clone.next_outputs(count)


mt19937_next = clone_from_outputs


# --------------------------------------------------------------------------
# Linear congruential generator
# --------------------------------------------------------------------------

def _solve_congruence(a: int, b: int, modulus: int) -> list[int]:
    """All solutions of a*x = b (mod modulus), possibly empty."""
    a %= modulus
    b %= modulus
    divisor = math.gcd(a, modulus)
    if b % divisor:
        return []
    reduced_mod = modulus // divisor
    inverse = pow(a // divisor, -1, reduced_mod) if reduced_mod > 1 else 0
    first = (inverse * (b // divisor)) % reduced_mod
    return [first + i * reduced_mod for i in range(divisor)]


def _recover_modulus(states: list[int]) -> int:
    diffs = [states[i + 1] - states[i] for i in range(len(states) - 1)]
    determinants = [diffs[i + 2] * diffs[i] - diffs[i + 1] ** 2
                    for i in range(len(diffs) - 2)]
    modulus = 0
    for value in determinants:
        modulus = math.gcd(modulus, value)
    return abs(modulus)


def crack_lcg(states, modulus: int | None = None) -> dict:
    """Recover LCG parameters ``a``, ``c`` (and ``m`` if unknown).

    ``states`` are consecutive full outputs ``s, a*s+c, ...`` modulo ``m``.
    With an unknown modulus at least six states are recommended; the
    modulus is recovered from the gcd of determinant expressions and the
    result is verified against every supplied state.
    """
    values = [int(state) for state in (states or [])]
    if len(values) < 3:
        raise ValueError("At least three consecutive states are required.")
    if modulus is None:
        if len(values) < 5:
            raise ValueError(
                "Recovering an unknown modulus needs at least five states.")
        modulus = _recover_modulus(values)
        if modulus <= max(values):
            raise ValueError(
                "Modulus recovery failed; supply more states or the modulus.")
    modulus = int(modulus)
    if modulus <= 1:
        raise ValueError("Modulus must be greater than one.")
    diff_a = (values[1] - values[0]) % modulus
    diff_b = (values[2] - values[1]) % modulus
    candidates = _solve_congruence(diff_a, diff_b, modulus)
    if not candidates:
        raise ValueError("States are inconsistent with an LCG of this modulus.")
    for multiplier in candidates:
        increment = (values[1] - multiplier * values[0]) % modulus
        if all((multiplier * values[i] + increment) % modulus == values[i + 1]
               for i in range(len(values) - 1)):
            next_state = (multiplier * values[-1] + increment) % modulus
            following = []
            current = values[-1]
            for _ in range(5):
                current = (multiplier * current + increment) % modulus
                following.append(current)
            return {"modulus": modulus, "m": modulus,
                    "multiplier": multiplier, "a": multiplier,
                    "increment": increment, "c": increment,
                    "next": next_state, "next_states": following,
                    "verified": True, "states_used": len(values)}
    raise ValueError("No LCG parameters fit all supplied states.")


# --------------------------------------------------------------------------
# Elliptic curves over prime fields: y^2 = x^3 + a*x + b (mod p)
# --------------------------------------------------------------------------

Point = tuple[int, int] | None  # None is the point at infinity


def _curve_params(a, p, curve) -> tuple[int, int]:
    if curve is not None:
        if isinstance(curve, dict):
            a = curve.get("a", a)
            p = curve.get("p", curve.get("modulus", p))
        else:
            a, _b, p = curve  # (a, b, p) tuple
    if a is None or p is None:
        raise ValueError("Curve coefficient a and prime p are required.")
    return int(a), int(p)


def ecc_is_on_curve(point, a=None, b=None, p=None, curve=None) -> bool:
    if point is None:
        return True
    a_value, p_value = _curve_params(a, p, curve)
    if b is None and isinstance(curve, dict):
        b = curve.get("b")
    if b is None and isinstance(curve, (tuple, list)):
        b = curve[1]
    if b is None:
        raise ValueError("Curve coefficient b is required.")
    x, y = point
    return (y * y - (x ** 3 + a_value * x + int(b))) % p_value == 0


def ecc_point_add(first, second, a=None, p=None, curve=None):
    """Add two points; ``None`` is the identity (point at infinity)."""
    a_value, p_value = _curve_params(a, p, curve)
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = (int(first[0]) % p_value, int(first[1]) % p_value)
    x2, y2 = (int(second[0]) % p_value, int(second[1]) % p_value)
    if x1 == x2 and (y1 + y2) % p_value == 0:
        return None
    if (x1, y1) == (x2, y2):
        if y1 == 0:
            return None
        slope = (3 * x1 * x1 + a_value) * pow(2 * y1, -1, p_value) % p_value
    else:
        slope = (y2 - y1) * pow((x2 - x1) % p_value, -1, p_value) % p_value
    x3 = (slope * slope - x1 - x2) % p_value
    y3 = (slope * (x1 - x3) - y1) % p_value
    return (x3, y3)


def ecc_point_multiply(scalar: int, point, a=None, p=None, curve=None):
    """Scalar multiplication by double-and-add (negative scalars allowed)."""
    a_value, p_value = _curve_params(a, p, curve)
    scalar = int(scalar)
    if point is None or scalar == 0:
        return None
    if scalar < 0:
        point = (point[0], (-point[1]) % p_value)
        scalar = -scalar
    result = None
    addend = (int(point[0]) % p_value, int(point[1]) % p_value)
    while scalar:
        if scalar & 1:
            result = ecc_point_add(result, addend, a_value, p_value)
        addend = ecc_point_add(addend, addend, a_value, p_value)
        scalar >>= 1
    return result


def ecc_point_order(point, a=None, p=None, curve=None, limit: int = 100000):
    """Order of a point by repeated addition (small curves only)."""
    a_value, p_value = _curve_params(a, p, curve)
    current, order = point, 1
    while current is not None and order <= limit:
        current = ecc_point_add(current, point, a_value, p_value)
        order += 1
    return order if current is None else None


def _small_subgroup_example() -> dict:
    """Deterministically find a tiny curve with a small-order point."""
    for p in (101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157):
        for a in range(0, 12):
            for b in range(1, 12):
                if (4 * a ** 3 + 27 * b ** 2) % p == 0:
                    continue
                for x in range(p):
                    rhs = (x ** 3 + a * x + b) % p
                    for y in range(p):
                        if (y * y) % p != rhs or y == 0:
                            continue
                        order = ecc_point_order((x, y), a, p, limit=64)
                        if order and 3 <= order <= 12:
                            return {"p": p, "a": a, "b": b,
                                    "point": (x, y), "order": order}
    raise RuntimeError("No small-subgroup example found.")


def ecc_small_subgroup_lab(secret: int = 12345) -> dict:
    """Demonstrate small-subgroup confinement against a naive ECDH victim.

    The attacker supplies a point ``H`` of small order ``r``. The victim
    computes ``secret * H``, which can take only ``r`` values, so the
    attacker recovers ``secret mod r`` by enumeration. Repeating with
    several small orders and CRT recovers the full secret, which is why
    implementations must validate points and use cofactor clearing.
    """
    example = _small_subgroup_example()
    p, a, b = example["p"], example["a"], example["b"]
    point, order = example["point"], example["order"]
    shared = ecc_point_multiply(secret, point, a, p)
    recovered = None
    candidates = []
    for guess in range(order):
        candidate = ecc_point_multiply(guess, point, a, p)
        candidates.append({"residue": guess, "point": candidate})
        if candidate == shared:
            recovered = guess
    return {
        "curve": {"a": a, "b": b, "p": p,
                  "equation": f"y^2 = x^3 + {a}x + {b} (mod {p})"},
        "attacker_point": point, "order": order,
        "victim_secret": secret, "shared_point": shared,
        "recovered_residue": recovered,
        "secret_mod_order": secret % order,
        "verified": recovered == secret % order,
        "candidates": candidates,
        "explanation": [
            "The attacker point has small order r, so secret*H depends "
            "only on secret mod r.",
            "Enumerating the r possible multiples reveals secret mod r.",
            "Several small orders plus CRT reconstruct the whole secret.",
            "Defence: validate that peer points lie on the curve and in "
            "the correct prime-order subgroup (or clear the cofactor).",
        ],
    }


# --------------------------------------------------------------------------
# Timing side-channel helper
# --------------------------------------------------------------------------

def _stats(values: list[float]) -> dict:
    ordered = sorted(values)
    mean = statistics.fmean(values)
    median = statistics.median(values)
    stdev = statistics.pstdev(values) if len(values) > 1 else 0.0
    # Trimmed mean (drop outer 10 percent) resists scheduler outliers.
    trim = int(len(ordered) * 0.1)
    core = ordered[trim:len(ordered) - trim] if len(ordered) - 2 * trim > 0 \
        else ordered
    return {"count": len(values), "mean": mean, "median": median,
            "stdev": stdev, "min": ordered[0], "max": ordered[-1],
            "trimmed_mean": statistics.fmean(core)}


def _welch_t(first: list[float], second: list[float]) -> float:
    if len(first) < 2 or len(second) < 2:
        return 0.0
    var1 = statistics.variance(first) / len(first)
    var2 = statistics.variance(second) / len(second)
    denominator = math.sqrt(var1 + var2)
    if denominator == 0:
        return 0.0 if statistics.fmean(first) == statistics.fmean(second) \
            else math.inf
    return (statistics.fmean(first) - statistics.fmean(second)) / denominator


def analyze_timing(samples) -> dict:
    """Analyse timing samples for a side-channel signal.

    Accepts a flat list of numbers (single-series statistics), a dict of
    ``label -> [times]``, or a list of dicts with ``label``/``input`` and
    ``time``/``elapsed``/``duration`` keys. With two or more groups the
    slowest and fastest medians are compared with a Welch t statistic and
    Cohen's d; ``|t| > 4`` with a meaningful relative gap is reported as a
    likely leak.
    """
    groups: dict[str, list[float]] = defaultdict(list)
    if isinstance(samples, dict):
        for label, values in samples.items():
            groups[str(label)] = [float(v) for v in values]
    elif samples and isinstance(samples[0], dict):
        for entry in samples:
            label = str(entry.get("label", entry.get("input", "sample")))
            value = entry.get("time", entry.get("elapsed",
                                               entry.get("duration")))
            if value is not None:
                groups[label].append(float(value))
    else:
        groups["samples"] = [float(v) for v in (samples or [])]
    groups = {label: values for label, values in groups.items() if values}
    if not groups:
        raise ValueError("No timing samples supplied.")
    per_group = {label: _stats(values) for label, values in groups.items()}
    result = {"groups": per_group,
              "recommendations": [
                  "Interleave measurements of each candidate to cancel "
                  "drift, and repeat until medians stabilise.",
                  "Compare medians or trimmed means, not single samples.",
                  "Confirm any signal with a fresh, larger sample set."]}
    if len(groups) == 1:
        stats = next(iter(per_group.values()))
        result.update({"verdict": "single series",
                       "coefficient_of_variation":
                           stats["stdev"] / stats["mean"]
                           if stats["mean"] else 0.0})
        return result
    ranked = sorted(per_group.items(), key=lambda item: item[1]["median"])
    fast_label, fast = ranked[0]
    slow_label, slow = ranked[-1]
    t_stat = _welch_t(groups[slow_label], groups[fast_label])
    pooled = math.sqrt((fast["stdev"] ** 2 + slow["stdev"] ** 2) / 2) or 1.0
    cohens_d = (slow["mean"] - fast["mean"]) / pooled
    median_gap = slow["median"] - fast["median"]
    relative = median_gap / fast["median"] if fast["median"] else 0.0
    likely = abs(t_stat) > 4 and relative > 0.02
    result.update({
        "fastest": fast_label, "slowest": slow_label,
        "median_gap": median_gap, "relative_gap": relative,
        "welch_t": t_stat, "cohens_d": cohens_d,
        "likely_leak": likely,
        "verdict": ("likely timing leak: the slowest group is "
                    "statistically distinguishable" if likely else
                    "inconclusive: collect more samples or reduce noise"),
        "ranking": [{"label": label, "median": stats["median"],
                     "mean": stats["mean"], "count": stats["count"]}
                    for label, stats in reversed(ranked)],
    })
    return result


timing_helper = analyze_timing
timing_compare = analyze_timing
