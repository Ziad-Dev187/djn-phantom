"""v1.1.0 tests: steganography (PNG/BMP LSB, WAV DTMF/Morse/
spectrogram), forensics parsers/IOC/timeline, and firmware analysis.
All fixtures are constructed locally; no external tools are executed."""
import io
import math
import struct
import tarfile
import unittest
import wave
import zipfile
import zlib

from djn_phantom import firmware, forensics, stego


# ----------------------------------------------------------------------
# Fixture builders
# ----------------------------------------------------------------------

def _png_chunk(ctype, body):
    return (struct.pack(">I", len(body)) + ctype + body
            + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF))


def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def make_png(width, height, rows, color_type=2, bit_depth=8,
             palette=None, filter_types=None, text=None):
    """Encode raw sample rows (lists of ints) as a PNG byte string."""
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bytes_per_sample = bit_depth // 8
    bpp = channels * bytes_per_sample
    raw = bytearray()
    prev = bytearray(width * bpp)
    for y, row in enumerate(rows):
        if bit_depth == 8:
            line = bytearray(row)
        else:
            line = bytearray()
            for value in row:
                line += struct.pack(">H", value)
        filter_type = (filter_types[y % len(filter_types)]
                       if filter_types else 0)
        filtered = bytearray(len(line))
        for i, value in enumerate(line):
            left = line[i - bpp] if i >= bpp else 0
            up = prev[i]
            upper_left = prev[i - bpp] if i >= bpp else 0
            if filter_type == 0:
                predictor = 0
            elif filter_type == 1:
                predictor = left
            elif filter_type == 2:
                predictor = up
            elif filter_type == 3:
                predictor = (left + up) >> 1
            else:
                predictor = _paeth(left, up, upper_left)
            filtered[i] = (value - predictor) & 0xFF
        raw.append(filter_type)
        raw += filtered
        prev = line
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type,
                       0, 0, 0)
    png = bytearray(b"\x89PNG\r\n\x1a\n")
    png += _png_chunk(b"IHDR", ihdr)
    if palette is not None:
        png += _png_chunk(b"PLTE", bytes(
            component for rgb in palette for component in rgb))
    if text:
        png += _png_chunk(b"tEXt", b"Comment\x00" + text.encode())
    png += _png_chunk(b"IDAT", zlib.compress(bytes(raw)))
    png += _png_chunk(b"IEND", b"")
    return bytes(png)


def embed_lsb(samples, payload, channels=3, order=(0, 1, 2)):
    """Embed payload bytes MSB-first into channel LSBs of flat samples."""
    samples = list(samples)
    bits = []
    for byte in payload:
        bits.extend((byte >> shift) & 1 for shift in range(7, -1, -1))
    positions = []
    for pixel in range(len(samples) // channels):
        for channel in order:
            positions.append(pixel * channels + channel)
    assert len(bits) <= len(positions)
    for position, bit in zip(positions, bits):
        samples[position] = (samples[position] & ~1) | bit
    return samples


def rows_from_samples(samples, width, channels):
    stride = width * channels
    return [samples[i:i + stride]
            for i in range(0, len(samples), stride)]


def make_bmp(width, height, samples_rgb):
    """Encode flat RGB samples as a 24-bit BMP byte string."""
    row_stride = ((width * 3 + 3) // 4) * 4
    pixel_bytes = bytearray()
    for y in range(height - 1, -1, -1):  # bottom-up storage
        row = bytearray()
        for x in range(width):
            base = (y * width + x) * 3
            r, g, b = samples_rgb[base:base + 3]
            row += bytes([b, g, r])
        row += b"\x00" * (row_stride - width * 3)
        pixel_bytes += row
    data_offset = 54
    header = bytearray()
    header += b"BM"
    header += struct.pack("<IHHI", data_offset + len(pixel_bytes),
                          0, 0, data_offset)
    header += struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0,
                          len(pixel_bytes), 2835, 2835, 0, 0)
    return bytes(header) + bytes(pixel_bytes)


def make_wav(samples, sample_rate=8000):
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)
        frames = b"".join(
            struct.pack("<h", max(-32768, min(32767, int(s * 32767))))
            for s in samples)
        wav.writeframes(frames)
    return buffer.getvalue()


def tone(freqs, duration, sample_rate=8000, amplitude=0.45):
    count = int(duration * sample_rate)
    return [amplitude * sum(math.sin(2 * math.pi * f * i / sample_rate)
                            for f in freqs) / len(freqs)
            for i in range(count)]


def silence(duration, sample_rate=8000):
    return [0.0] * int(duration * sample_rate)


# ----------------------------------------------------------------------
# Steganography: images
# ----------------------------------------------------------------------

class PngStegoTests(unittest.TestCase):
    def test_png_lsb_flag_extraction_all_filters(self):
        width, height = 64, 32
        base = [120] * (width * height * 3)
        samples = embed_lsb(base, b"flag{png_lsb_hidden}\x00")
        rows = rows_from_samples(samples, width, 3)
        data = make_png(width, height, rows, color_type=2,
                        filter_types=[0, 1, 2, 3, 4])
        result = stego.analyze_image(data, "sample.png")
        self.assertEqual(result["format"], "PNG")
        self.assertEqual((result["width"], result["height"]), (64, 32))
        self.assertEqual(result["channels"], 3)
        self.assertIn("flag{png_lsb_hidden}", result["possible_flags"])
        rgb_msb = next(e for e in result["lsb_extractions"]
                       if e["order"] == "RGB"
                       and e["bit_order"] == "msb_first")
        self.assertIn("flag{png_lsb_hidden}", rgb_msb["text_preview"])
        orders = {e["order"] for e in result["lsb_extractions"]}
        self.assertTrue({"RGB", "BGR", "R", "G", "B"} <= orders)
        bit_orders = {e["bit_order"] for e in result["lsb_extractions"]}
        self.assertEqual(bit_orders, {"msb_first", "lsb_first"})
        for stats in result["channel_stats"]:
            self.assertIn("mean", stats)
            self.assertIn("lsb_ones_ratio", stats)
        self.assertGreaterEqual(result["lsb_entropy"], 0.0)
        self.assertIn("chi_square", result["lsb_randomness"])
        self.assertTrue(result["findings"])

    def test_png_palette_and_16bit_and_text_chunk(self):
        palette = [(10, 20, 30), (200, 100, 50), (0, 255, 0)]
        rows = [[0, 1, 2, 1], [2, 2, 0, 1]]
        data = make_png(4, 2, rows, color_type=3, palette=palette,
                        text="note flag{text_chunk}")
        result = stego.analyze_image(data, "palette.png")
        self.assertEqual(result["channels"], 3)
        self.assertEqual(result["channel_names"], ["R", "G", "B"])
        self.assertIn("flag{text_chunk}", result["possible_flags"])
        self.assertTrue(result["text_chunks"])

        rows16 = [[0x8000, 0x4000, 0x2000] * 4] * 2
        data16 = make_png(4, 2, rows16, color_type=2, bit_depth=16)
        decoded = stego.decode_png(data16)
        self.assertEqual(decoded["bit_depth"], 16)
        self.assertEqual(decoded["samples"][:3],
                         [0x8000, 0x4000, 0x2000])

        gray_alpha = make_png(2, 1, [[100, 255, 150, 128]], color_type=4)
        result_ga = stego.analyze_image(gray_alpha)
        self.assertEqual(result_ga["channel_names"], ["Gray", "Alpha"])

    def test_bmp_lsb_flag_extraction(self):
        width, height = 64, 16
        base = [90] * (width * height * 3)
        samples = embed_lsb(base, b"CTF{bmp_lsb_works}\x00")
        data = make_bmp(width, height, samples)
        result = stego.analyze_image(data, "sample.bmp")
        self.assertEqual(result["format"], "BMP")
        self.assertEqual((result["width"], result["height"]), (64, 16))
        self.assertIn("CTF{bmp_lsb_works}", result["possible_flags"])

    def test_stego_dispatch_tools_and_commands(self):
        tools = stego.detect_stego_tools()
        names = {tool["name"] for tool in tools}
        self.assertEqual(names,
                         {"steghide", "zsteg", "exiftool", "pngcheck"})
        for tool in tools:
            self.assertIn("installed", tool)
            if not tool["installed"]:
                self.assertIn("apt install", tool["install_command"])
        commands = stego.stego_commands("my image.png")
        self.assertTrue(any("zsteg" in c["command"] for c in commands))
        self.assertTrue(any("steghide extract" in c["command"]
                            for c in commands))
        unknown = stego.analyze_stego_bytes(b"\x00\x01\x02\x03", "x.bin")
        self.assertEqual(unknown["format"], "Unknown")
        with self.assertRaises(ValueError):
            stego.analyze_image(b"not an image")


# ----------------------------------------------------------------------
# Steganography: audio
# ----------------------------------------------------------------------

class WavStegoTests(unittest.TestCase):
    def test_dtmf_detection(self):
        key_tones = {
            "1": (697, 1209), "2": (697, 1336), "3": (697, 1477),
            "4": (770, 1209), "5": (770, 1336), "9": (852, 1477),
            "0": (941, 1336), "#": (941, 1477),
        }
        samples = []
        for digit in "1337#0".replace("7", "4"):
            samples += tone(key_tones[digit], 0.15)
            samples += silence(0.08)
        data = make_wav(samples)
        result = stego.analyze_wav(data, "tones.wav")
        self.assertEqual(result["format"], "WAV")
        self.assertEqual(result["sample_rate"], 8000)
        self.assertEqual(result["channels"], 1)
        self.assertGreater(result["duration_seconds"], 1.0)
        self.assertGreater(result["peak"], 0.3)
        self.assertGreater(result["rms"], 0.0)
        self.assertTrue(result["waveform_peaks"])
        self.assertEqual(result["dtmf_digits"], "1334#0")
        self.assertTrue(result["dtmf"]["segments"])

    def test_morse_detection(self):
        unit = 0.08
        samples = []
        # SOS: ... --- ...
        pattern = [1, 1, 1, 3, 3, 3, 1, 1, 1]
        for index, units in enumerate(pattern):
            samples += tone([700], units * unit, amplitude=0.6)
            if index in (2, 5):
                samples += silence(3 * unit)
            elif index < len(pattern) - 1:
                samples += silence(unit)
        data = make_wav(samples)
        result = stego.analyze_wav(data, "morse.wav")
        self.assertTrue(result["morse"]["plausible"])
        self.assertEqual(result["morse_text"], "SOS")
        self.assertIn("...", result["morse"]["symbols"])

    def test_spectrogram_and_svg(self):
        samples = tone([1000], 0.5, amplitude=0.6)
        data = make_wav(samples)
        result = stego.analyze_wav(data)
        spec = result["spectrogram"]
        self.assertTrue(spec["frequency_bins"])
        self.assertTrue(spec["time_frames"])
        self.assertEqual(len(spec["magnitudes"]),
                         len(spec["frequency_bins"]))
        self.assertEqual(len(spec["magnitudes"][0]),
                         len(spec["time_frames"]))
        flat = [value for row in spec["magnitudes"] for value in row]
        self.assertTrue(all(0.0 <= value <= 1.0 for value in flat))
        self.assertGreater(max(flat), 0.9)
        svg = stego.spectrogram_svg(data)
        self.assertIn("<svg", svg)
        self.assertIn("Spectrogram", svg)
        dispatched = stego.analyze_stego_bytes(data, "tone.wav")
        self.assertEqual(dispatched["format"], "WAV")


# ----------------------------------------------------------------------
# Forensics
# ----------------------------------------------------------------------

class ForensicsParserTests(unittest.TestCase):
    def test_tool_detection_and_commands(self):
        tools = forensics.detect_forensics_tools()
        self.assertEqual({t["name"] for t in tools},
                         {"volatility3", "yara", "capa", "floss"})
        vol = forensics.volatility_commands("mem.raw")
        self.assertTrue(any("windows.pslist" in c["command"]
                            for c in vol))
        self.assertTrue(any("windows.netscan" in c["command"]
                            for c in vol))
        yara = forensics.yara_commands("rules.yar", "sample.bin")
        self.assertTrue(any(c["command"].startswith("yara -s")
                            for c in yara))
        capa = forensics.capa_commands("sample.exe")
        self.assertTrue(any("--json" in c["command"] for c in capa))
        floss = forensics.floss_commands("sample.exe")
        self.assertTrue(any("--only decoded" in c["command"]
                            for c in floss))

    def test_volatility_parser(self):
        text = (
            "Volatility 3 Framework 2.5.0\n"
            "PID\tPPID\tImageFileName\tOffset(V)\tThreads\tHandles\t"
            "SessionId\tWow64\tCreateTime\n"
            "4\t0\tSystem\t0xfa800000\t100\t500\t-\tFalse\t"
            "2026-12-01 10:00:00\n"
            "1234\t4\texplorer.exe\t0xfa801000\t30\t900\t1\tFalse\t"
            "2026-12-01 10:01:00\n"
            "5678\t1234\tmimikatz.exe\t0xfa802000\t5\t120\t1\tFalse\t"
            "2026-12-01 10:02:00\n"
            "0xfa803000 TCPv4 192.168.1.5:49152 203.0.113.9:4444 "
            "ESTABLISHED 5678 mimikatz.exe\n"
            "flag{memory_flag}\n"
        )
        result = forensics.parse_volatility_output(text)
        names = [p["name"] for p in result["processes"]]
        self.assertEqual(names,
                         ["System", "explorer.exe", "mimikatz.exe"])
        self.assertEqual(result["processes"][2]["pid"], 5678)
        self.assertEqual(result["processes"][2]["ppid"], 1234)
        self.assertEqual(len(result["connections"]), 1)
        self.assertEqual(result["connections"][0]["state"],
                         "ESTABLISHED")
        self.assertTrue(any("mimikatz" in f
                            for f in result["findings"]))
        self.assertIn("flag{memory_flag}", result["possible_flags"])

    def test_yara_parser(self):
        text = (
            "Suspicious_Powershell /samples/evil.ps1\n"
            "0x1a:$a: Invoke-Mimikatz\n"
            "0x40:$b: http://bad.example.test/payload\n"
            "Packed_PE /samples/packed.exe\n"
        )
        result = forensics.parse_yara_output(text)
        self.assertEqual(len(result["matches"]), 2)
        self.assertEqual(result["matches"][0]["rule"],
                         "Suspicious_Powershell")
        self.assertEqual(len(result["matches"][0]["strings"]), 2)
        self.assertEqual(result["matches"][0]["strings"][0]["offset"],
                         "0x1a")
        self.assertIn("http://bad.example.test/payload",
                      result["iocs"]["urls"])

    def test_capa_parser_text_and_json(self):
        text = (
            "md5                 0123456789abcdef0123456789abcdef\n"
            "path                sample.exe\n"
            "\n"
            "Capability                              Namespace\n"
            "create TCP socket                       communication/socket/tcp\n"
            "persist via Run registry key            persistence/registry/run\n"
            "\n"
            "create TCP socket\n"
            "  namespace  communication/socket/tcp\n"
            "  ATT&CK     Command and Control::Application Layer "
            "Protocol [T1071]\n"
        )
        result = forensics.parse_capa_output(text)
        names = [c["name"] for c in result["capabilities"]]
        self.assertIn("create TCP socket", names)
        self.assertIn("persist via Run registry key", names)
        socket_cap = next(c for c in result["capabilities"]
                          if c["name"] == "create TCP socket")
        self.assertEqual(socket_cap["namespace"],
                         "communication/socket/tcp")
        self.assertTrue(socket_cap["attack"])
        self.assertEqual(socket_cap["attack"][0]["id"], "T1071")
        self.assertTrue(result["attack_techniques"])

        payload = (
            '{"rules": {"encrypt data using RC4": {"meta": '
            '{"namespace": "data-manipulation/encryption/rc4", '
            '"attack": [{"tactic": "Defense Evasion", '
            '"technique": "Obfuscated Files or Information", '
            '"id": "T1027"}]}}}}'
        )
        parsed = forensics.parse_capa_output(payload)
        self.assertEqual(parsed["capabilities"][0]["name"],
                         "encrypt data using RC4")
        self.assertEqual(
            parsed["capabilities"][0]["attack"][0]["id"], "T1027")

    def test_floss_parser(self):
        text = (
            "FLOSS static strings (2)\n"
            "kernel32.dll\n"
            "C:\\Windows\\System32\\cmd.exe\n"
            "\n"
            "FLOSS decoded strings (2)\n"
            "http://c2.example.test/beacon\n"
            "flag{decoded_string}\n"
            "\n"
            "FLOSS stack strings (1)\n"
            "powershell -enc AAAA\n"
        )
        result = forensics.parse_floss_output(text)
        self.assertEqual(len(result["static_strings"]), 2)
        self.assertEqual(len(result["decoded_strings"]), 2)
        self.assertEqual(len(result["stack_strings"]), 1)
        self.assertIn("http://c2.example.test/beacon",
                      result["iocs"]["urls"])
        self.assertIn("flag{decoded_string}",
                      result["possible_flags"])

    def test_ioc_extraction(self):
        text = (
            "Contact admin@Example.COM or visit "
            "https://evil.example.test/drop?id=1 and "
            "http://203.0.113.7:8080/x. Mirror at cdn.bad-host.net. "
            "Server 198.51.100.23 responded. "
            "MD5 0123456789abcdef0123456789abcdef "
            "SHA1 0123456789abcdef0123456789abcdef01234567 "
            "SHA256 " + "a" * 64 + " "
            "flag{ioc_hunt} dropped C:\\Users\\Public\\evil.exe and "
            "/etc/cron.d/backdoor plus /tmp/.hidden/run.sh. "
            "Repeat https://evil.example.test/drop?id=1 for dedupe. "
            "The file report.pdf is not a domain."
        )
        iocs = forensics.extract_iocs(text)
        self.assertEqual(iocs["urls"].count(
            "https://evil.example.test/drop?id=1"), 1)
        self.assertIn("evil.example.test", iocs["domains"])
        self.assertIn("cdn.bad-host.net", iocs["domains"])
        self.assertNotIn("report.pdf", iocs["domains"])
        self.assertIn("203.0.113.7", iocs["ipv4"])
        self.assertIn("198.51.100.23", iocs["ipv4"])
        self.assertIn("admin@Example.COM", iocs["emails"])
        self.assertEqual(iocs["hashes"]["md5"],
                         ["0123456789abcdef0123456789abcdef"])
        self.assertEqual(len(iocs["hashes"]["sha1"]), 1)
        self.assertEqual(iocs["hashes"]["sha256"], ["a" * 64])
        self.assertIn("flag{ioc_hunt}", iocs["flags"])
        self.assertTrue(any(p.startswith("C:\\Users")
                            for p in iocs["file_paths"]["windows"]))
        self.assertIn("/etc/cron.d/backdoor",
                      iocs["file_paths"]["unix"])


class TimelineTests(unittest.TestCase):
    def test_timeline_csv_text_sorting_and_iocs(self):
        evtx_csv = (
            "TimeCreated,EventID,Provider,Channel,Computer,Message\n"
            "2026-12-13 09:15:00,4625,Microsoft-Windows-Security-Auditing,"
            "Security,WS-01,Failed logon from 203.0.113.9\n"
            "12/13/2026 8:00:00 AM,4624,Microsoft-Windows-Security-Auditing,"
            "Security,WS-01,Successful logon\n"
        )
        text_log = (
            "2026-12-13T07:30:00Z sshd: accepted password for admin "
            "from 198.51.100.4\n"
            "13/Dec/2026:10:45:00 +0000 GET /admin HTTP/1.1 200 "
            "https://portal.example.test/admin\n"
            "a line without a timestamp\n"
        )
        generic_csv = (
            "date,time,event_id,description\n"
            "2026-12-13,06:00:00,100,Service started\n"
        )
        result = forensics.build_timeline([
            {"name": "security.evtx.csv", "format": "evtx_csv",
             "content": evtx_csv},
            {"name": "auth.log", "format": "text", "content": text_log},
            {"name": "events.csv", "format": "csv",
             "content": generic_csv},
        ])
        events = result["events"]
        self.assertEqual(result["count"], 5)
        stamps = [e["timestamp"] for e in events]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(events[0]["event_id"], 100)
        self.assertEqual(events[1]["source"], "auth.log")
        self.assertEqual(events[2]["event_id"], 4624)
        self.assertEqual(events[3]["event_id"], 4625)
        self.assertIn("203.0.113.9", result["iocs"]["ipv4"])
        self.assertIn("portal.example.test", result["iocs"]["domains"])
        markdown = forensics.timeline_markdown(result)
        self.assertIn("| Timestamp (UTC) |", markdown)
        self.assertIn("4625", markdown)
        self.assertIn("security.evtx.csv", markdown)

    def test_parse_timestamp_formats(self):
        iso = forensics.parse_timestamp("2026-12-13T04:49:22Z")
        self.assertEqual(iso.hour, 4)
        offset = forensics.parse_timestamp("2026-12-13T06:49:22+02:00")
        self.assertEqual(offset.hour, 4)
        us = forensics.parse_timestamp("12/13/2026 4:49:22 PM")
        self.assertEqual(us.hour, 16)
        self.assertIsNone(forensics.parse_timestamp("no date here"))


# ----------------------------------------------------------------------
# Firmware
# ----------------------------------------------------------------------

def make_tar(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def make_elf_arm():
    header = bytearray(52)
    header[0:4] = b"\x7fELF"
    header[4] = 1   # 32-bit
    header[5] = 1   # little-endian
    header[6] = 1   # version
    struct.pack_into("<H", header, 16, 2)      # ET_EXEC
    struct.pack_into("<H", header, 18, 0x28)   # EM_ARM
    return bytes(header)


class FirmwareTests(unittest.TestCase):
    def test_signature_scan_and_plan(self):
        tar_bytes = make_tar({
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "etc/shadow": b"root:$6$hash:19000:0:99999:7:::\n",
            "etc/init.d/rcS": b"#!/bin/sh\n",
            "www/index.html": b"<html></html>",
            "etc/ssl/private.key": b"-----BEGIN PRIVATE KEY-----",
            "bin/busybox": make_elf_arm(),
        })
        blob = (
            b"\x27\x05\x19\x56" + b"\x00" * 60      # uImage header
            + b"hsqs" + b"\x00" * 100               # SquashFS
            + b"\x1f\x8b\x08\x00" + b"\x00" * 50    # gzip stream
            + b"\xd0\x0d\xfe\xed" + b"\x00" * 40    # DTB
            + make_elf_arm()
            + tar_bytes
        )
        result = firmware.analyze_firmware(blob, "router.bin")
        names = [s["name"] for s in result["signatures"]]
        self.assertTrue(any(n.startswith("SquashFS") for n in names))
        self.assertIn("gzip", names)
        self.assertIn("uImage", names)
        self.assertIn("DTB", names)
        self.assertTrue(any(n.startswith("ELF") for n in names))
        offsets = [s["offset"] for s in result["signatures"]]
        self.assertEqual(offsets, sorted(offsets))
        squashfs = next(s for s in result["signatures"]
                        if s["name"].startswith("SquashFS"))
        self.assertEqual(squashfs["offset"], 64)
        self.assertIn("arm", result["architectures"])
        self.assertGreater(result["entropy"], 0.0)
        self.assertTrue(any("binwalk -e" in c
                            for c in result["commands"]))
        self.assertTrue(any("unsquashfs" in c
                            for c in result["commands"]))
        self.assertIsNotNone(result["qemu_plan"])
        self.assertEqual(result["qemu_plan"]["architecture"], "arm")
        self.assertTrue(result["findings"])
        self.assertTrue(result["uart_jtag_notes"])

    def test_tar_and_zip_inventory(self):
        tar_bytes = make_tar({
            "etc/passwd": b"root:x:0:0::/root:/bin/sh\n",
            "www/cgi-bin/admin.cgi": b"#!/bin/sh\n",
            "usr/bin/app": b"\x7fELF",
        })
        inventory = firmware.archive_inventory(tar_bytes)
        self.assertEqual(inventory["format"], "tar")
        self.assertEqual(inventory["total_entries"], 3)
        interesting = {item["path"]
                       for item in inventory["interesting_paths"]}
        self.assertIn("etc/passwd", interesting)
        self.assertIn("www/cgi-bin/admin.cgi", interesting)

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("etc/shadow", "root:*:19000::::::")
            archive.writestr("readme.txt", "notes")
        zip_inventory = firmware.archive_inventory(buffer.getvalue())
        self.assertEqual(zip_inventory["format"], "zip")
        self.assertEqual(zip_inventory["total_entries"], 2)
        self.assertTrue(zip_inventory["interesting_paths"])

        empty = firmware.archive_inventory(b"\x00" * 1024)
        self.assertEqual(empty["total_entries"], 0)
        self.assertIsNone(empty["format"])

    def test_qemu_plans_and_tools(self):
        for arch, emulator in (("arm", "qemu-system-arm"),
                               ("mips", "qemu-system-mips"),
                               ("mipsel", "qemu-system-mipsel"),
                               ("x86_64", "qemu-system-x86_64"),
                               ("ppc", "qemu-system-ppc")):
            plan = firmware.qemu_plan(arch)
            self.assertEqual(plan["architecture"], arch)
            self.assertEqual(plan["emulator"], emulator)
            self.assertTrue(plan["commands"])
            self.assertTrue(any(emulator in c["command"]
                                for c in plan["commands"]))
            self.assertTrue(plan["notes"])
        self.assertEqual(firmware.qemu_plan("amd64")["architecture"],
                         "x86_64")
        with self.assertRaises(ValueError):
            firmware.qemu_plan("sparc")
        tools = firmware.detect_firmware_tools()
        names = {t["name"] for t in tools}
        self.assertTrue({"binwalk", "unsquashfs", "jefferson",
                         "ubireader_extract_images", "qemu-system-arm",
                         "qemu-system-mips", "qemu-system-x86_64",
                         "strings", "file"} <= names)
        notes = firmware.uart_jtag_notes()
        self.assertTrue(any("UART" in note for note in notes))
        self.assertTrue(any("JTAG" in note for note in notes))

    def test_mipsel_elf_refinement(self):
        header = bytearray(52)
        header[0:4] = b"\x7fELF"
        header[4] = 1
        header[5] = 1  # little-endian MIPS
        struct.pack_into("<H", header, 18, 0x08)
        result = firmware.analyze_firmware(bytes(header) + b"\x00" * 64,
                                           "mips.bin")
        self.assertIn("mipsel", result["architectures"])


if __name__ == "__main__":
    unittest.main()
