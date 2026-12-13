"""Steganography analysis: built-in PNG/BMP LSB analysis and WAV analysis.

The decoders in this module use only the Python standard library. PNG
support covers colour types 0, 2, 3, 4 and 6 at bit depths 8 and 16
(non-interlaced), including palette images and all five scanline
filters. BMP support covers uncompressed 24-bit and 32-bit images.
WAV support covers PCM sample widths of 8, 16, 24 and 32 bits, with a
manual RIFF parser as a fallback for files the ``wave`` module rejects
(for example IEEE float WAV files).

External tools (steghide, zsteg, exiftool, pngcheck) are detected when
present and copy-ready command templates are provided; nothing is
executed by this module.
"""
from __future__ import annotations

import cmath
import math
import re
import shlex
import shutil
import struct
import wave
import zlib
from collections import Counter
from pathlib import Path

FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PIXELS = 64 * 1024 * 1024
MAX_PREVIEW = 1000


# --------------------------------------------------------------------------
# Tool detection and command templates
# --------------------------------------------------------------------------

_STEGO_TOOLS = [
    ("steghide", "steghide",
     "Extract data embedded with steghide (mainly JPEG, BMP and WAV)."),
    ("zsteg", "zsteg",
     "Detect LSB steganography in PNG and BMP files."),
    ("exiftool", "libimage-exiftool-perl",
     "Read metadata, comments and embedded text chunks."),
    ("pngcheck", "pngcheck",
     "Validate PNG structure and list chunks."),
]


def detect_stego_tools(which=shutil.which) -> list[dict]:
    """Report which external steganography tools are installed."""
    tools = []
    for name, package, purpose in _STEGO_TOOLS:
        path = which(name)
        tools.append({
            "name": name,
            "installed": bool(path),
            "path": path,
            "install_command": "" if path else f"sudo apt install -y {package}",
            "purpose": purpose,
        })
    return tools


def stego_commands(filename: str = "") -> list[dict]:
    """Copy-ready command templates for external steganography tools."""
    target = shlex.quote(filename or "image.png")
    return [
        {"name": "Metadata (exiftool)",
         "command": f"exiftool {target}",
         "purpose": "Inspect metadata, comments and text chunks."},
        {"name": "Printable strings",
         "command": f"strings -n 6 {target}",
         "purpose": "Look for plain-text flags, URLs and passwords."},
        {"name": "PNG structure (pngcheck)",
         "command": f"pngcheck -v {target}",
         "purpose": "List PNG chunks and detect appended or malformed data."},
        {"name": "LSB scan (zsteg)",
         "command": f"zsteg -a {target}",
         "purpose": "Test all common LSB channel orders and bit orders."},
        {"name": "Steghide information",
         "command": f"steghide info {target}",
         "purpose": "Check whether steghide data is embedded."},
        {"name": "Steghide extraction",
         "command": f"steghide extract -sf {target}",
         "purpose": "Extract steghide data (a passphrase may be required)."},
        {"name": "Embedded files (binwalk)",
         "command": f"binwalk {target}",
         "purpose": "Detect files appended to or embedded in the image."},
    ]


# --------------------------------------------------------------------------
# PNG decoder
# --------------------------------------------------------------------------

_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PNG_CHANNEL_NAMES = {
    0: ["Gray"],
    2: ["R", "G", "B"],
    3: ["Palette index"],
    4: ["Gray", "Alpha"],
    6: ["R", "G", "B", "A"],
}


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png(data: bytes) -> dict:
    """Decode a non-interlaced PNG (bit depths 8 and 16) to raw pixels.

    Returns a dictionary with width, height, channel names and a flat
    list of interleaved sample values (row-major, top row first).
    Palette images are expanded to RGB (or RGBA when a tRNS chunk is
    present). Sample values keep their native range (0-255 or
    0-65535), so the least significant bit is ``value & 1``.
    """
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("Not a PNG file: signature mismatch.")
    pos = len(PNG_SIGNATURE)
    ihdr = None
    palette: list[tuple[int, int, int]] = []
    transparency: bytes = b""
    idat = bytearray()
    chunks: list[dict] = []
    text_chunks: list[dict] = []
    trailing = 0
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        if len(body) < length:
            raise ValueError("Truncated PNG chunk.")
        name = ctype.decode("ascii", "replace")
        chunks.append({"type": name, "offset": pos, "length": length})
        if ctype == b"IHDR":
            ihdr = struct.unpack(">IIBBBBB", body[:13])
        elif ctype == b"PLTE":
            palette = [(body[i], body[i + 1], body[i + 2])
                       for i in range(0, len(body) - 2, 3)]
        elif ctype == b"tRNS":
            transparency = body
        elif ctype == b"IDAT":
            idat.extend(body)
        elif ctype in (b"tEXt", b"iTXt", b"zTXt"):
            text_chunks.append(_parse_png_text_chunk(name, body))
        pos += 12 + length
        if ctype == b"IEND":
            trailing = len(data) - pos
            break
    if ihdr is None:
        raise ValueError("PNG file has no IHDR chunk.")
    width, height, bit_depth, color_type, _comp, _filt, interlace = ihdr
    if color_type not in _PNG_CHANNELS:
        raise ValueError(f"Unsupported PNG colour type: {color_type}.")
    if bit_depth not in (8, 16):
        raise ValueError(
            f"Unsupported PNG bit depth: {bit_depth}. "
            "Built-in decoding covers bit depths 8 and 16.")
    if interlace != 0:
        raise ValueError(
            "Interlaced (Adam7) PNG files are not supported by the "
            "built-in decoder; convert the file or use an external tool.")
    if width <= 0 or height <= 0 or width * height > MAX_PIXELS:
        raise ValueError("PNG dimensions are invalid or unreasonably large.")
    channels = _PNG_CHANNELS[color_type]
    bytes_per_sample = bit_depth // 8
    bpp = channels * bytes_per_sample  # bytes per pixel, for filtering
    stride = width * bpp
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise ValueError(f"PNG image data could not be decompressed: {exc}") from exc
    expected = height * (stride + 1)
    if len(raw) < expected:
        raise ValueError("PNG image data is shorter than the declared dimensions.")
    # Undo the per-scanline filters (types 0-4).
    rows: list[bytearray] = []
    prev = bytearray(stride)
    offset = 0
    for _y in range(height):
        filter_type = raw[offset]
        line = bytearray(raw[offset + 1:offset + 1 + stride])
        offset += stride + 1
        if filter_type == 0:
            pass
        elif filter_type == 1:  # Sub
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                upper_left = prev[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth(left, prev[i], upper_left)) & 0xFF
        else:
            raise ValueError(f"Unknown PNG scanline filter type: {filter_type}.")
        rows.append(line)
        prev = line
    # Convert scanline bytes to interleaved sample values.
    samples: list[int] = []
    if bit_depth == 8:
        for line in rows:
            samples.extend(line)
    else:
        for line in rows:
            samples.extend(struct.unpack(f">{len(line) // 2}H", bytes(line)))
    channel_names = list(_PNG_CHANNEL_NAMES[color_type])
    if color_type == 3:
        if not palette:
            raise ValueError("Palette PNG file has no PLTE chunk.")
        expanded: list[int] = []
        has_alpha = bool(transparency)
        for index in samples:
            if index >= len(palette):
                raise ValueError("Palette index out of range.")
            r, g, b = palette[index]
            expanded.extend((r, g, b))
            if has_alpha:
                expanded.append(transparency[index] if index < len(transparency) else 255)
        samples = expanded
        channel_names = ["R", "G", "B", "A"] if has_alpha else ["R", "G", "B"]
    return {
        "format": "PNG",
        "width": width,
        "height": height,
        "channels": len(channel_names),
        "channel_names": channel_names,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "samples": samples,
        "chunks": chunks,
        "text_chunks": text_chunks,
        "trailing_bytes": trailing,
    }


def _parse_png_text_chunk(name: str, body: bytes) -> dict:
    try:
        if name == "tEXt":
            keyword, _, value = body.partition(b"\x00")
            return {"keyword": keyword.decode("latin-1"),
                    "text": value.decode("latin-1")}
        if name == "zTXt":
            keyword, _, rest = body.partition(b"\x00")
            text = zlib.decompress(rest[1:]).decode("latin-1", "replace")
            return {"keyword": keyword.decode("latin-1"), "text": text}
        # iTXt: keyword, compression flag, method, language, translated, text
        keyword, _, rest = body.partition(b"\x00")
        if len(rest) >= 2:
            compressed = rest[0]
            rest = rest[2:]
            _language, _, rest = rest.partition(b"\x00")
            _translated, _, text_bytes = rest.partition(b"\x00")
            if compressed:
                text_bytes = zlib.decompress(text_bytes)
            return {"keyword": keyword.decode("latin-1"),
                    "text": text_bytes.decode("utf-8", "replace")}
    except (zlib.error, UnicodeDecodeError, IndexError):
        pass
    return {"keyword": "", "text": body.decode("latin-1", "replace")[:500]}


# --------------------------------------------------------------------------
# BMP decoder
# --------------------------------------------------------------------------

def decode_bmp(data: bytes) -> dict:
    """Decode an uncompressed 24-bit or 32-bit BMP file to raw pixels.

    Samples are returned in R, G, B (, A) order, row-major from the
    top row, regardless of the BGR(A) storage order and row direction
    used inside the file.
    """
    if len(data) < 54 or data[:2] != b"BM":
        raise ValueError("Not a BMP file: signature mismatch.")
    data_offset = struct.unpack_from("<I", data, 10)[0]
    dib_size = struct.unpack_from("<I", data, 14)[0]
    if dib_size < 40:
        raise ValueError("Unsupported BMP DIB header (BITMAPINFOHEADER required).")
    width = struct.unpack_from("<i", data, 18)[0]
    raw_height = struct.unpack_from("<i", data, 22)[0]
    planes = struct.unpack_from("<H", data, 26)[0]
    bpp = struct.unpack_from("<H", data, 28)[0]
    compression = struct.unpack_from("<I", data, 30)[0]
    if planes != 1 or width <= 0 or raw_height == 0:
        raise ValueError("BMP dimensions are invalid.")
    if bpp not in (24, 32):
        raise ValueError(
            f"Unsupported BMP bit depth: {bpp}. "
            "Built-in decoding covers 24-bit and 32-bit BMP files.")
    if compression != 0:
        raise ValueError("Compressed BMP files are not supported by the "
                         "built-in decoder.")
    height = abs(raw_height)
    top_down = raw_height < 0
    if width * height > MAX_PIXELS:
        raise ValueError("BMP dimensions are unreasonably large.")
    bytes_per_pixel = bpp // 8
    row_stride = ((width * bytes_per_pixel + 3) // 4) * 4
    needed = data_offset + row_stride * height
    if len(data) < needed:
        raise ValueError("BMP pixel data is truncated.")
    channels = bytes_per_pixel
    samples: list[int] = [0] * (width * height * channels)
    for y in range(height):
        file_row = y if top_down else (height - 1 - y)
        base = data_offset + file_row * row_stride
        out = y * width * channels
        for x in range(width):
            src = base + x * bytes_per_pixel
            # File order is B, G, R (, A); canonical order is R, G, B (, A).
            samples[out] = data[src + 2]
            samples[out + 1] = data[src + 1]
            samples[out + 2] = data[src]
            if channels == 4:
                samples[out + 3] = data[src + 3]
            out += channels
    return {
        "format": "BMP",
        "width": width,
        "height": height,
        "channels": channels,
        "channel_names": ["R", "G", "B", "A"][:channels],
        "bit_depth": bpp,
        "color_type": None,
        "samples": samples,
        "chunks": [],
        "text_chunks": [],
        "trailing_bytes": max(0, len(data) - needed),
    }


# --------------------------------------------------------------------------
# Image analysis
# --------------------------------------------------------------------------

def _channel_orders(channel_names: list[str]) -> list[tuple[str, list[int]]]:
    """Channel orders to test for LSB extraction, as (label, indices)."""
    index = {name: i for i, name in enumerate(channel_names)}
    orders: list[tuple[str, list[int]]] = []
    if all(name in index for name in ("R", "G", "B")):
        orders.append(("RGB", [index["R"], index["G"], index["B"]]))
        if "A" in index:
            orders.append(("RGBA", [index["R"], index["G"], index["B"], index["A"]]))
        orders.append(("BGR", [index["B"], index["G"], index["R"]]))
    elif len(channel_names) > 1:
        orders.append(("".join(channel_names),
                       list(range(len(channel_names)))))
    for name in channel_names:
        orders.append((name, [index[name]]))
    return orders


def _pack_bits(bits: list[int], bit_order: str) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        if bit_order == "msb_first":
            for bit in bits[i:i + 8]:
                byte = (byte << 1) | bit
        else:  # lsb_first: the first extracted bit is bit 0
            for position, bit in enumerate(bits[i:i + 8]):
                byte |= bit << position
        out.append(byte)
    return bytes(out)


def _text_preview(raw: bytes, limit: int = MAX_PREVIEW) -> str:
    text = raw[:limit].decode("utf-8", "replace")
    return "".join(ch if (ch.isprintable() or ch in "\n\r\t") else "."
                   for ch in text)


def _printable_ratio(raw: bytes, limit: int = 4096) -> float:
    sample = raw[:limit]
    if not sample:
        return 0.0
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)


def analyze_image(data: bytes, filename: str = "") -> dict:
    """Analyse a PNG or BMP image for LSB steganography indicators."""
    if data.startswith(PNG_SIGNATURE):
        image = decode_png(data)
    elif data[:2] == b"BM":
        image = decode_bmp(data)
    else:
        raise ValueError(
            "Unsupported image format for built-in analysis. "
            "PNG and BMP files are supported; for other formats use the "
            "external tools listed by detect_stego_tools().")
    width, height = image["width"], image["height"]
    channels = image["channels"]
    names = image["channel_names"]
    samples = image["samples"]
    pixel_count = width * height

    channel_stats = []
    for channel in range(channels):
        values = samples[channel::channels]
        count = len(values)
        ones = sum(v & 1 for v in values)
        channel_stats.append({
            "channel": names[channel],
            "count": count,
            "mean": round(sum(values) / count, 4) if count else 0.0,
            "min": min(values) if values else 0,
            "max": max(values) if values else 0,
            "lsb_ones_ratio": round(ones / count, 6) if count else 0.0,
        })

    extractions = []
    all_flags: list[str] = []
    for label, order in _channel_orders(names):
        bits: list[int] = []
        for pixel in range(pixel_count):
            base = pixel * channels
            for channel in order:
                bits.append(samples[base + channel] & 1)
        for bit_order in ("msb_first", "lsb_first"):
            raw = _pack_bits(bits, bit_order)
            flags = sorted(set(FLAG_RE.findall(
                raw.decode("latin-1", "ignore"))))
            for flag in flags:
                if flag not in all_flags:
                    all_flags.append(flag)
            extractions.append({
                "order": label,
                "bit_order": bit_order,
                "byte_length": len(raw),
                "printable_ratio": round(_printable_ratio(raw), 4),
                "text_preview": _text_preview(raw),
                "possible_flags": flags,
            })

    # LSB-plane statistics over every channel.
    total_bits = len(samples)
    ones = sum(v & 1 for v in samples)
    zeros = total_bits - ones
    ratio = ones / total_bits if total_bits else 0.0
    if 0.0 < ratio < 1.0:
        lsb_entropy = -(ratio * math.log2(ratio)
                        + (1 - ratio) * math.log2(1 - ratio))
    else:
        lsb_entropy = 0.0
    packed = _pack_bits([v & 1 for v in samples], "msb_first")
    if packed:
        counts = Counter(packed)
        lsb_byte_entropy = -sum((c / len(packed)) * math.log2(c / len(packed))
                                 for c in counts.values())
    else:
        lsb_byte_entropy = 0.0
    expected = total_bits / 2 if total_bits else 0.0
    chi_square = (((ones - expected) ** 2 + (zeros - expected) ** 2) / expected
                  if expected else 0.0)
    if total_bits and abs(ratio - 0.5) < 0.02:
        assessment = ("LSB plane is close to uniformly random, which is "
                      "consistent with embedded or encrypted LSB data.")
    elif total_bits and abs(ratio - 0.5) < 0.10:
        assessment = ("LSB plane is moderately balanced; embedded data "
                      "cannot be ruled out from this indicator alone.")
    else:
        assessment = ("LSB plane is strongly biased, which is typical of "
                      "an unmodified image without LSB payload.")

    best = max(extractions,
               key=lambda e: (bool(e["possible_flags"]), e["printable_ratio"]),
               default=None)
    findings: list[str] = []
    if all_flags:
        findings.append(
            "Possible flag found in LSB extraction: " + ", ".join(all_flags))
    for chunk in image["text_chunks"]:
        findings.append(
            f"Text chunk '{chunk['keyword']}': {chunk['text'][:200]}")
        for flag in FLAG_RE.findall(chunk["text"]):
            if flag not in all_flags:
                all_flags.append(flag)
    if image["trailing_bytes"]:
        findings.append(
            f"{image['trailing_bytes']} byte(s) of trailing data after the "
            "image data; inspect for appended files.")
    if best and best["printable_ratio"] > 0.9 and not best["possible_flags"]:
        findings.append(
            f"LSB extraction ({best['order']}, {best['bit_order']}) is "
            "mostly printable text; review the preview.")
    findings.append(assessment)

    return {
        "filename": filename,
        "format": image["format"],
        "width": width,
        "height": height,
        "channels": channels,
        "channel_names": names,
        "bit_depth": image["bit_depth"],
        "color_type": image["color_type"],
        "channel_stats": channel_stats,
        "per_channel_stats": channel_stats,
        "lsb_extractions": extractions,
        "printable_text_preview": best["text_preview"] if best else "",
        "possible_flags": all_flags,
        "lsb_entropy": round(lsb_entropy, 6),
        "lsb_byte_entropy": round(lsb_byte_entropy, 4),
        "lsb_randomness": {
            "ones": ones,
            "zeros": zeros,
            "ones_ratio": round(ratio, 6),
            "chi_square": round(chi_square, 4),
            "assessment": assessment,
        },
        "chunks": image["chunks"],
        "text_chunks": image["text_chunks"],
        "trailing_bytes": image["trailing_bytes"],
        "findings": findings,
    }


# --------------------------------------------------------------------------
# WAV parsing
# --------------------------------------------------------------------------

def _samples_from_frames(frames: bytes, channels: int,
                         sample_width: int) -> list[float]:
    """Convert interleaved PCM frames to mono floats in [-1.0, 1.0]."""
    mono: list[float] = []
    frame_size = channels * sample_width
    usable = len(frames) - (len(frames) % frame_size) if frame_size else 0
    for offset in range(0, usable, frame_size):
        total = 0.0
        for channel in range(channels):
            start = offset + channel * sample_width
            chunk = frames[start:start + sample_width]
            if sample_width == 1:
                total += (chunk[0] - 128) / 128.0
            elif sample_width == 2:
                total += struct.unpack("<h", chunk)[0] / 32768.0
            elif sample_width == 3:
                value = int.from_bytes(chunk, "little", signed=True)
                total += value / 8388608.0
            elif sample_width == 4:
                total += struct.unpack("<i", chunk)[0] / 2147483648.0
            else:
                raise ValueError(f"Unsupported WAV sample width: {sample_width}.")
        mono.append(total / channels)
    return mono


def _parse_wav_manual(data: bytes) -> dict:
    """Manual RIFF/WAVE parser used when the wave module rejects a file."""
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("Not a WAV file: RIFF/WAVE signature mismatch.")
    fmt = None
    frames = b""
    pos = 12
    while pos + 8 <= len(data):
        chunk_id = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        body = data[pos + 8:pos + 8 + size]
        if chunk_id == b"fmt " and len(body) >= 16:
            fmt = struct.unpack_from("<HHIIHH", body, 0)
        elif chunk_id == b"data":
            frames = body
        pos += 8 + size + (size % 2)
    if fmt is None or not frames:
        raise ValueError("WAV file is missing its fmt or data chunk.")
    audio_format, channels, sample_rate, _rate, _align, bits = fmt
    sample_width = max(1, bits // 8)
    if audio_format == 3 and bits == 32:  # IEEE float
        values = struct.unpack(f"<{len(frames) // 4}f",
                               frames[:len(frames) // 4 * 4])
        mono = [sum(values[i:i + channels]) / channels
                for i in range(0, len(values) - channels + 1, channels)]
    elif audio_format == 1:
        mono = _samples_from_frames(frames, channels, sample_width)
    else:
        raise ValueError(f"Unsupported WAV audio format code: {audio_format}.")
    return {"sample_rate": sample_rate, "channels": channels,
            "sample_width": sample_width, "samples": mono}


def parse_wav(data: bytes) -> dict:
    """Parse WAV bytes into mono samples using wave, with manual fallback."""
    import io
    try:
        with wave.open(io.BytesIO(data), "rb") as wav:
            channels = wav.getnchannels()
            sample_width = wav.getsampwidth()
            sample_rate = wav.getframerate()
            frames = wav.readframes(wav.getnframes())
        if channels <= 0 or sample_rate <= 0:
            raise ValueError("WAV header reports invalid channel count or rate.")
        mono = _samples_from_frames(frames, channels, sample_width)
        return {"sample_rate": sample_rate, "channels": channels,
                "sample_width": sample_width, "samples": mono}
    except (wave.Error, EOFError, ValueError):
        return _parse_wav_manual(data)


# --------------------------------------------------------------------------
# Spectrogram
# --------------------------------------------------------------------------

def _dft_magnitudes(window: list[float], bins: int) -> list[float]:
    """Magnitudes of the first ``bins`` DFT bins of a real window."""
    n = len(window)
    magnitudes = []
    for k in range(bins):
        step = cmath.exp(-2j * math.pi * k / n)
        phasor = 1 + 0j
        total = 0j
        for value in window:
            total += value * phasor
            phasor *= step
        magnitudes.append(abs(total) / n)
    return magnitudes


def spectrogram(samples: list[float], sample_rate: int,
                window_size: int = 256, bins: int = 64,
                max_frames: int = 120) -> dict:
    """Compute a magnitude spectrogram as bins x time frames.

    Magnitudes are normalised to the range 0.0-1.0 using a logarithmic
    scale so that quiet tones remain visible next to loud ones.
    """
    if not samples or sample_rate <= 0:
        return {"frequency_bins": [], "time_frames": [], "magnitudes": [],
                "window_size": window_size, "hop": window_size}
    window_size = max(32, min(window_size, 1024))
    bins = max(4, min(bins, window_size // 2))
    if len(samples) <= window_size:
        hop = max(1, len(samples) // 4)
        starts = list(range(0, max(1, len(samples) - window_size // 2), hop))
    else:
        hop = max(window_size // 2,
                  (len(samples) - window_size) // max(1, max_frames - 1) + 1)
        starts = list(range(0, len(samples) - window_size + 1, hop))
        starts = starts[:max_frames]
    hann = [0.5 - 0.5 * math.cos(2 * math.pi * i / (window_size - 1))
            for i in range(window_size)]
    columns: list[list[float]] = []
    peak = 0.0
    for start in starts:
        segment = samples[start:start + window_size]
        if len(segment) < window_size:
            segment = segment + [0.0] * (window_size - len(segment))
        windowed = [segment[i] * hann[i] for i in range(window_size)]
        column = _dft_magnitudes(windowed, bins)
        peak = max(peak, max(column) if column else 0.0)
        columns.append(column)
    # Transpose to bins x frames and normalise on a log scale.
    magnitudes: list[list[float]] = []
    log_peak = math.log1p(peak * 100.0) if peak > 0 else 1.0
    for b in range(bins):
        row = []
        for column in columns:
            value = math.log1p(column[b] * 100.0) / log_peak if peak > 0 else 0.0
            row.append(round(min(1.0, value), 4))
        magnitudes.append(row)
    return {
        "frequency_bins": [round(b * sample_rate / window_size, 2)
                           for b in range(bins)],
        "time_frames": [round(start / sample_rate, 4) for start in starts],
        "magnitudes": magnitudes,
        "window_size": window_size,
        "hop": hop,
        "max_frequency": round((bins - 1) * sample_rate / window_size, 2),
    }


def spectrogram_svg(data: bytes, width: int = 800, height: int = 400) -> str:
    """Render the spectrogram of WAV bytes as a standalone SVG string."""
    parsed = parse_wav(data)
    spec = spectrogram(parsed["samples"], parsed["sample_rate"],
                       window_size=256, bins=48, max_frames=100)
    magnitudes = spec["magnitudes"]
    bins = len(magnitudes)
    frames = len(spec["time_frames"])
    margin_left, margin_bottom, margin_top = 64, 36, 28
    plot_w = max(10, width - margin_left - 16)
    plot_h = max(10, height - margin_top - margin_bottom)
    cell_w = plot_w / frames if frames else plot_w
    cell_h = plot_h / bins if bins else plot_h
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" fill="#101418"/>',
        f'<text x="{margin_left}" y="18" fill="#e8edf2" '
        f'font-family="sans-serif" font-size="13">Spectrogram</text>',
    ]
    for b in range(bins):
        y = margin_top + plot_h - (b + 1) * cell_h
        for f in range(frames):
            value = magnitudes[b][f]
            if value <= 0.02:
                continue
            red = int(30 + 225 * value)
            green = int(40 + 160 * value * value)
            blue = int(90 + 60 * (1 - value))
            parts.append(
                f'<rect x="{margin_left + f * cell_w:.1f}" y="{y:.1f}" '
                f'width="{cell_w + 0.5:.1f}" height="{cell_h + 0.5:.1f}" '
                f'fill="rgb({red},{green},{blue})"/>')
    max_freq = spec["max_frequency"]
    duration = (len(parsed["samples"]) / parsed["sample_rate"]
                if parsed["sample_rate"] else 0.0)
    parts.append(
        f'<text x="6" y="{margin_top + 10}" fill="#aeb9c4" '
        f'font-family="sans-serif" font-size="11">{max_freq:.0f} Hz</text>')
    parts.append(
        f'<text x="6" y="{margin_top + plot_h}" fill="#aeb9c4" '
        f'font-family="sans-serif" font-size="11">0 Hz</text>')
    parts.append(
        f'<text x="{margin_left}" y="{height - 10}" fill="#aeb9c4" '
        f'font-family="sans-serif" font-size="11">Time (0 to '
        f'{duration:.2f} s)</text>')
    parts.append("</svg>")
    return "".join(parts)


# --------------------------------------------------------------------------
# DTMF detection (Goertzel)
# --------------------------------------------------------------------------

_DTMF_ROWS = [697, 770, 852, 941]
_DTMF_COLS = [1209, 1336, 1477, 1633]
_DTMF_KEYS = [["1", "2", "3", "A"], ["4", "5", "6", "B"],
              ["7", "8", "9", "C"], ["*", "0", "#", "D"]]


def _goertzel_power(samples: list[float], sample_rate: int,
                    frequency: float) -> float:
    n = len(samples)
    if n == 0:
        return 0.0
    k = round(n * frequency / sample_rate)
    omega = 2 * math.pi * k / n
    coeff = 2 * math.cos(omega)
    s_prev = 0.0
    s_prev2 = 0.0
    for value in samples:
        s = value + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    power = s_prev2 ** 2 + s_prev ** 2 - coeff * s_prev * s_prev2
    return max(0.0, power) / (n * n)


def detect_dtmf(samples: list[float], sample_rate: int) -> dict:
    """Detect DTMF digits with Goertzel filters over sliding frames."""
    if not samples or sample_rate <= 0:
        return {"digits": "", "segments": []}
    frame = max(64, int(sample_rate * 0.040))   # 40 ms analysis frame
    hop = max(32, int(sample_rate * 0.020))     # 20 ms hop
    peak = max(abs(s) for s in samples) or 1.0
    frame_digits: list[str | None] = []
    starts = list(range(0, max(1, len(samples) - frame + 1), hop))
    if not starts:
        starts = [0]
    for start in starts:
        segment = samples[start:start + frame]
        if len(segment) < frame:
            segment = segment + [0.0] * (frame - len(segment))
        rms = math.sqrt(sum(s * s for s in segment) / len(segment))
        if rms < 0.08 * peak:
            frame_digits.append(None)
            continue
        row_powers = [_goertzel_power(segment, sample_rate, f)
                      for f in _DTMF_ROWS]
        col_powers = [_goertzel_power(segment, sample_rate, f)
                      for f in _DTMF_COLS]
        row = max(range(4), key=lambda i: row_powers[i])
        col = max(range(4), key=lambda i: col_powers[i])
        row_sorted = sorted(row_powers, reverse=True)
        col_sorted = sorted(col_powers, reverse=True)
        # Both tones must dominate their group and carry real energy.
        dominant = (
            row_powers[row] > 4 * max(row_sorted[1], 1e-12)
            and col_powers[col] > 4 * max(col_sorted[1], 1e-12)
            and row_powers[row] > 0.01 * peak * peak
            and col_powers[col] > 0.01 * peak * peak
            and 0.2 < row_powers[row] / max(col_powers[col], 1e-12) < 5.0
        )
        frame_digits.append(_DTMF_KEYS[row][col] if dominant else None)
    # Collapse runs; a digit must persist for at least two frames.
    digits: list[str] = []
    segments: list[dict] = []
    run_digit: str | None = None
    run_start = 0
    run_length = 0

    def flush(end_index: int) -> None:
        if run_digit is not None and run_length >= 2:
            digits.append(run_digit)
            segments.append({
                "digit": run_digit,
                "start_seconds": round(run_start * hop / sample_rate, 3),
                "end_seconds": round(end_index * hop / sample_rate, 3),
            })

    for i, digit in enumerate(frame_digits):
        if digit == run_digit:
            run_length += 1
        else:
            flush(i)
            run_digit, run_start, run_length = digit, i, 1
    flush(len(frame_digits))
    return {"digits": "".join(digits), "segments": segments}


# --------------------------------------------------------------------------
# Morse audio detection
# --------------------------------------------------------------------------

_MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".",
    "--..--": ",", "..--..": "?", "-....-": "-", "-..-.": "/",
}


def detect_morse(samples: list[float], sample_rate: int) -> dict:
    """Detect Morse code tones from the amplitude envelope.

    The envelope is thresholded, on/off runs are measured, and the dot
    unit is estimated from the shortest tone and intra-letter gap.
    The result is marked plausible only when the decoded symbols map
    cleanly to characters.
    """
    empty = {"text": "", "symbols": "", "plausible": False,
             "unit_ms": None, "confidence": 0.0}
    if not samples or sample_rate <= 0:
        return empty
    frame = max(16, int(sample_rate * 0.005))  # 5 ms envelope frames
    envelope = []
    for start in range(0, len(samples), frame):
        segment = samples[start:start + frame]
        envelope.append(math.sqrt(sum(s * s for s in segment) / len(segment)))
    peak = max(envelope) if envelope else 0.0
    if peak <= 0.01:
        return empty
    threshold = 0.30 * peak
    states = [value > threshold for value in envelope]
    # Measure runs, dropping leading and trailing silence.
    runs: list[tuple[bool, int]] = []
    for state in states:
        if runs and runs[-1][0] == state:
            runs[-1] = (state, runs[-1][1] + 1)
        else:
            runs.append((state, 1))
    while runs and not runs[0][0]:
        runs.pop(0)
    while runs and not runs[-1][0]:
        runs.pop()
    # Merge runs shorter than 15 ms into their neighbours (debounce).
    merged: list[tuple[bool, int]] = []
    for state, length in runs:
        if merged and length < 3 and merged[-1][0] != state:
            merged[-1] = (merged[-1][0], merged[-1][1] + length)
        elif merged and merged[-1][0] == state:
            merged[-1] = (state, merged[-1][1] + length)
        else:
            merged.append((state, length))
    on_runs = [length for state, length in merged if state]
    off_runs = [length for state, length in merged if not state]
    if len(on_runs) < 3:
        return empty
    frame_ms = frame * 1000.0 / sample_rate
    unit_frames = min(on_runs)
    if off_runs:
        unit_frames = min(unit_frames, min(off_runs))
    if unit_frames <= 0:
        return empty
    letters: list[str] = []
    symbols: list[str] = []
    current = ""
    valid = 0
    total = 0
    for state, length in merged:
        units = length / unit_frames
        if state:
            current += "." if units < 2.0 else "-"
        else:
            if units < 2.0:
                continue  # intra-letter gap
            if current:
                symbols.append(current)
                total += 1
                if current in _MORSE:
                    letters.append(_MORSE[current])
                    valid += 1
                else:
                    letters.append("?")
                current = ""
            if units >= 5.0:
                letters.append(" ")
                symbols.append("/")
    if current:
        symbols.append(current)
        total += 1
        if current in _MORSE:
            letters.append(_MORSE[current])
            valid += 1
        else:
            letters.append("?")
    text = "".join(letters).strip()
    text = re.sub(r"\s+", " ", text)
    confidence = valid / total if total else 0.0
    # A single repeated symbol length (for example equal DTMF tones)
    # is not credible Morse timing.
    distinct_on = len({round(length / unit_frames) for length in on_runs})
    plausible = bool(text) and confidence >= 0.8 and total >= 2 \
        and distinct_on >= 1 and "?" not in text
    return {
        "text": text if plausible else "",
        "candidate_text": text,
        "symbols": " ".join(symbols),
        "plausible": plausible,
        "unit_ms": round(unit_frames * frame_ms, 2),
        "confidence": round(confidence, 3),
    }


# --------------------------------------------------------------------------
# WAV analysis and dispatch
# --------------------------------------------------------------------------

def analyze_wav(data: bytes, filename: str = "") -> dict:
    """Analyse WAV audio: levels, waveform, spectrogram, DTMF, Morse."""
    parsed = parse_wav(data)
    samples = parsed["samples"]
    sample_rate = parsed["sample_rate"]
    duration = len(samples) / sample_rate if sample_rate else 0.0
    peak = max((abs(s) for s in samples), default=0.0)
    rms = (math.sqrt(sum(s * s for s in samples) / len(samples))
           if samples else 0.0)
    buckets = 200
    waveform_peaks: list[float] = []
    if samples:
        per_bucket = max(1, len(samples) // buckets)
        for start in range(0, len(samples), per_bucket):
            segment = samples[start:start + per_bucket]
            waveform_peaks.append(round(max(abs(s) for s in segment), 4))
        waveform_peaks = waveform_peaks[:buckets]
    dtmf = detect_dtmf(samples, sample_rate)
    morse = detect_morse(samples, sample_rate)
    findings: list[str] = []
    if dtmf["digits"]:
        findings.append(f"DTMF digits detected: {dtmf['digits']}")
    if morse["plausible"]:
        findings.append(f"Morse code detected: {morse['text']} "
                        f"({morse['symbols']})")
    if peak >= 0.999:
        findings.append("Audio peaks at full scale; clipping is possible.")
    if not findings:
        findings.append(
            "No DTMF or Morse pattern detected. Review the spectrogram "
            "for text or tones drawn in the frequency domain.")
    flags = sorted(set(FLAG_RE.findall(
        " ".join([dtmf["digits"], morse["text"]]))))
    return {
        "filename": filename,
        "format": "WAV",
        "sample_rate": sample_rate,
        "channels": parsed["channels"],
        "sample_width": parsed["sample_width"],
        "bits_per_sample": parsed["sample_width"] * 8,
        "frames": len(samples),
        "duration_seconds": round(duration, 4),
        "peak": round(peak, 4),
        "rms": round(rms, 4),
        "waveform_peaks": waveform_peaks,
        "spectrogram": spectrogram(samples, sample_rate),
        "dtmf": dtmf,
        "dtmf_digits": dtmf["digits"],
        "morse": morse,
        "morse_text": morse["text"],
        "possible_flags": flags,
        "findings": findings,
    }


def analyze_stego_bytes(data: bytes, filename: str = "") -> dict:
    """Dispatch steganography analysis by magic bytes."""
    if data.startswith(PNG_SIGNATURE) or data[:2] == b"BM":
        result = analyze_image(data, filename)
    elif data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        result = analyze_wav(data, filename)
    elif data[:3] == b"\xff\xd8\xff":
        result = {
            "filename": filename,
            "format": "JPEG",
            "possible_flags": sorted(set(FLAG_RE.findall(
                data.decode("latin-1", "ignore")))),
            "findings": [
                "JPEG LSB analysis is not built in. Use steghide and "
                "exiftool, and check for data appended after the EOI "
                "marker (FF D9).",
            ],
        }
    else:
        result = {
            "filename": filename,
            "format": "Unknown",
            "possible_flags": sorted(set(FLAG_RE.findall(
                data.decode("latin-1", "ignore")))),
            "findings": [
                "Format not recognised by the built-in steganography "
                "analysis. PNG, BMP and WAV files are supported; use "
                "the external tools for other formats.",
            ],
        }
    result["size"] = len(data)
    result["external_tools"] = detect_stego_tools()
    result["suggested_commands"] = stego_commands(filename)
    return result


def analyze_stego_file(path: str | Path) -> dict:
    """Analyse a file on disk by dispatching on its magic bytes."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    result = analyze_stego_bytes(path.read_bytes(), path.name)
    result["path"] = str(path)
    return result
