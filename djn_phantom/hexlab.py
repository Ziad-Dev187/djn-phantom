"""Hex viewer/editor, binary diff, and entropy profile."""
from __future__ import annotations

import hashlib
import math
from collections import Counter

MAX_HEX_BYTES = 4 * 1024 * 1024


def hexdump(data: bytes, offset: int = 0, length: int = 4096,
            width: int = 16) -> dict:
    if len(data) > MAX_HEX_BYTES:
        raise ValueError("File exceeds the 4 MB hex viewer limit.")
    offset = max(0, min(int(offset), len(data)))
    chunk = data[offset:offset + max(0, int(length))]
    rows = []
    for i in range(0, len(chunk), width):
        part = chunk[i:i + width]
        rows.append({
            "offset": offset + i,
            "hex": " ".join(f"{b:02x}" for b in part),
            "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in part),
        })
    return {"size": len(data), "offset": offset, "rows": rows,
            "sha256": hashlib.sha256(data).hexdigest()}


def apply_edits(data: bytes, edits: list[dict]) -> dict:
    """Apply byte edits [{offset, hex}] and return the edited copy (base64)."""
    import base64
    buf = bytearray(data)
    applied = []
    for edit in edits or []:
        offset = int(edit.get("offset", -1))
        raw = bytes.fromhex(str(edit.get("hex", "")).replace(" ", ""))
        if offset < 0 or offset + len(raw) > len(buf):
            raise ValueError(f"Edit at offset {offset} is outside the file.")
        if not raw:
            raise ValueError("Edit contains no bytes.")
        buf[offset:offset + len(raw)] = raw
        applied.append({"offset": offset, "bytes": len(raw)})
    return {"size": len(buf), "edits_applied": applied,
            "sha256_before": hashlib.sha256(data).hexdigest(),
            "sha256_after": hashlib.sha256(bytes(buf)).hexdigest(),
            "data_base64": base64.b64encode(bytes(buf)).decode("ascii")}


def binary_diff(a: bytes, b: bytes, max_ranges: int = 200) -> dict:
    ranges = []
    start = None
    limit = max(len(a), len(b))
    for i in range(limit):
        differ = (a[i] if i < len(a) else None) != (b[i] if i < len(b) else None)
        if differ and start is None:
            start = i
        if not differ and start is not None:
            ranges.append({"start": start, "end": i - 1, "length": i - start})
            start = None
            if len(ranges) >= max_ranges:
                break
    if start is not None and len(ranges) < max_ranges:
        ranges.append({"start": start, "end": limit - 1, "length": limit - start})
    differing = sum(r["length"] for r in ranges)
    return {
        "size_a": len(a), "size_b": len(b),
        "sha256_a": hashlib.sha256(a).hexdigest(),
        "sha256_b": hashlib.sha256(b).hexdigest(),
        "identical": a == b,
        "differing_bytes_in_ranges": differing,
        "ranges": ranges,
        "ranges_truncated": len(ranges) >= max_ranges,
    }


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def entropy_profile(data: bytes, blocks: int = 64) -> dict:
    if not data:
        return {"size": 0, "overall": 0.0, "blocks": [], "ascii_chart": ""}
    blocks = max(1, min(int(blocks), 512))
    size = max(1, math.ceil(len(data) / blocks))
    values = []
    for i in range(0, len(data), size):
        values.append(round(_entropy(data[i:i + size]), 3))
    levels = " .:-=+*#%@"
    chart = "".join(levels[min(len(levels) - 1, int(v / 8 * len(levels)))]
                    for v in values)
    return {"size": len(data), "overall": round(_entropy(data), 3),
            "block_size": size, "blocks": values, "ascii_chart": chart}
