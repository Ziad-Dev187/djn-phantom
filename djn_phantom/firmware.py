"""Firmware analysis: signature scanning, extraction planning, archive
inventory and QEMU emulation plans.

The scanner recognises the file systems, compression formats and
container formats most often found in embedded firmware images, and
reports their offsets so that partitions can be carved with standard
tools. Archive contents (tar and zip, including compressed tar) are
inventoried in memory and paths of interest to an analyst are
flagged. Nothing in this module executes external tools; it detects
them when present and provides copy-ready command templates.
"""
from __future__ import annotations

import hashlib
import io
import math
import shlex
import shutil
import struct
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

# --------------------------------------------------------------------------
# Tool detection
# --------------------------------------------------------------------------

_FIRMWARE_TOOLS = [
    ("binwalk", "binwalk",
     "Scan firmware images for embedded file systems and files."),
    ("unsquashfs", "squashfs-tools",
     "Extract SquashFS file systems."),
    ("jefferson", "jefferson",
     "Extract JFFS2 file systems."),
    ("ubireader_extract_images", "ubi-reader",
     "Extract UBI images and UBIFS file systems."),
    ("qemu-system-arm", "qemu-system-arm",
     "Emulate ARM systems."),
    ("qemu-system-mips", "qemu-system-mips",
     "Emulate MIPS systems."),
    ("qemu-system-x86_64", "qemu-system-x86",
     "Emulate x86-64 systems."),
    ("strings", "binutils",
     "Extract printable strings from binary files."),
    ("file", "file",
     "Identify file types from magic bytes."),
]


def detect_firmware_tools(which=shutil.which) -> list[dict]:
    """Report which external firmware tools are installed."""
    tools = []
    for name, package, purpose in _FIRMWARE_TOOLS:
        path = which(name)
        tools.append({
            "name": name,
            "installed": bool(path),
            "path": path,
            "install_command": "" if path else f"sudo apt install -y {package}",
            "purpose": purpose,
        })
    return tools


# --------------------------------------------------------------------------
# Signature scanning
# --------------------------------------------------------------------------

_ELF_MACHINES = {
    0x03: "x86", 0x08: "mips", 0x14: "ppc", 0x15: "ppc64",
    0x28: "arm", 0x2A: "sh", 0x32: "ia64", 0x3E: "x86_64",
    0xB7: "aarch64", 0xF3: "riscv", 0x08 + 0x100: "mips",
}
# (magic bytes, display name, kind, description)
_SIGNATURES = [
    (b"hsqs", "SquashFS (little-endian)", "filesystem",
     "SquashFS root file system; extract with unsquashfs."),
    (b"sqsh", "SquashFS (big-endian)", "filesystem",
     "SquashFS root file system; extract with unsquashfs."),
    (b"\x85\x19", "JFFS2", "filesystem",
     "JFFS2 flash file system node; extract with jefferson."),
    (b"UBI#", "UBI", "filesystem",
     "UBI erase-block header; extract with ubireader_extract_images."),
    (b"\x31\x18\x10\x06", "UBIFS", "filesystem",
     "UBIFS superblock; extract with ubireader_extract_images."),
    (b"\x45\x3d\xcd\x28", "CramFS (little-endian)", "filesystem",
     "CramFS read-only file system."),
    (b"\x28\xcd\x3d\x45", "CramFS (big-endian)", "filesystem",
     "CramFS read-only file system."),
    (b"\x1f\x8b", "gzip", "compression",
     "gzip compressed stream; decompress with gunzip."),
    (b"\xfd7zXZ\x00", "xz", "compression",
     "xz compressed stream; decompress with xz -d."),
    (b"\x5d\x00\x00\x80\x00", "lzma (possible)", "compression",
     "Possible raw LZMA stream; decompress with xz --format=lzma."),
    (b"BZh", "bzip2", "compression",
     "bzip2 compressed stream; decompress with bunzip2."),
    (b"\x28\xb5\x2f\xfd", "zstd", "compression",
     "zstd compressed stream; decompress with zstd -d."),
    (b"\x27\x05\x19\x56", "uImage", "container",
     "U-Boot legacy image header (kernel or ramdisk)."),
    (b"HDR0", "TRX", "container",
     "Broadcom TRX firmware container."),
    (b"\xd0\x0d\xfe\xed", "DTB", "container",
     "Flattened device tree blob; decompile with dtc -I dtb."),
    (b"PK\x03\x04", "ZIP archive", "archive",
     "ZIP archive; list contents with unzip -l."),
    (b"070701", "cpio archive", "archive",
     "cpio archive, commonly an initramfs; extract with cpio -idmv."),
]
MAX_PER_SIGNATURE = 50
MAX_SIGNATURES = 500


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _elf_details(data: bytes, offset: int) -> dict:
    details: dict = {}
    if offset + 20 > len(data):
        return details
    ei_class = data[offset + 4]
    ei_data = data[offset + 5]
    details["class"] = {1: "32-bit", 2: "64-bit"}.get(ei_class, "unknown")
    details["endianness"] = {1: "little", 2: "big"}.get(ei_data, "unknown")
    fmt = "<H" if ei_data == 1 else ">H"
    machine = struct.unpack_from(fmt, data, offset + 18)[0]
    details["e_machine"] = machine
    details["architecture"] = _ELF_MACHINES.get(machine, f"unknown ({machine})")
    return details


def scan_signatures(data: bytes) -> list[dict]:
    """Scan firmware bytes for known file system and format signatures."""
    found: list[dict] = []
    for magic, name, kind, description in _SIGNATURES:
        start = 0
        count = 0
        while count < MAX_PER_SIGNATURE:
            idx = data.find(magic, start)
            if idx < 0:
                break
            # The two-byte JFFS2 magic is weak; require a plausible
            # node type and length in the following bytes.
            if name == "JFFS2":
                if idx + 12 > len(data):
                    break
                node_type = struct.unpack_from("<H", data, idx + 2)[0]
                total_len = struct.unpack_from("<I", data, idx + 8)[0]
                if node_type not in (0xE001, 0xE002, 0x2001, 0x2002,
                                     0x2003, 0x2004, 0x2006, 0x2007,
                                     0x2008, 0x2009, 0x200A, 0x200B) \
                        or not (12 <= total_len <= len(data)):
                    start = idx + 1
                    continue
            found.append({
                "name": name,
                "type": name,
                "kind": kind,
                "offset": idx,
                "offset_hex": hex(idx),
                "description": description,
            })
            count += 1
            start = idx + 1
    # ELF executables, with architecture from e_machine.
    start = 0
    count = 0
    while count < MAX_PER_SIGNATURE:
        idx = data.find(b"\x7fELF", start)
        if idx < 0:
            break
        details = _elf_details(data, idx)
        arch = details.get("architecture", "unknown")
        found.append({
            "name": f"ELF executable ({arch})",
            "type": "ELF",
            "kind": "executable",
            "offset": idx,
            "offset_hex": hex(idx),
            "description": "ELF binary; determines the target architecture.",
            "details": details,
            "architecture": arch,
        })
        count += 1
        start = idx + 1
    # ext2/3/4: magic 0xEF53 sits 1080 bytes into the file system.
    start = 1080
    count = 0
    while count < 20:
        idx = data.find(b"\x53\xef", start)
        if idx < 0:
            break
        fs_offset = idx - 1080
        # The superblock fields around the magic must be plausible:
        # block size exponent at +1044 relative to the file system.
        if fs_offset + 1084 <= len(data):
            log_block_size = struct.unpack_from(
                "<I", data, fs_offset + 1044)[0]
            if log_block_size <= 6:
                found.append({
                    "name": "ext2/3/4",
                    "type": "ext2/3/4",
                    "kind": "filesystem",
                    "offset": fs_offset,
                    "offset_hex": hex(fs_offset),
                    "description": "ext2/3/4 file system; mount read-only "
                                   "or inspect with debugfs.",
                })
                count += 1
        start = idx + 1
    # tar archives carry "ustar" at offset 257 of each header block.
    idx = data.find(b"ustar", 257)
    if idx == 257 or (idx > 257 and (idx - 257) % 512 == 0):
        found.append({
            "name": "tar archive",
            "type": "tar archive",
            "kind": "archive",
            "offset": idx - 257,
            "offset_hex": hex(idx - 257),
            "description": "tar archive; list contents with tar -tvf.",
        })
    found.sort(key=lambda item: (item["offset"], item["name"]))
    return found[:MAX_SIGNATURES]


# --------------------------------------------------------------------------
# Archive inventory
# --------------------------------------------------------------------------

_INTERESTING_RULES = [
    ("etc/shadow", "Password hashes"),
    ("etc/passwd", "User accounts"),
    ("etc/init.d/", "Init script"),
    ("rcS", "Init script"),
    ("sbin/init", "Init binary"),
    ("www/", "Web root"),
    ("htdocs/", "Web root"),
    ("web/", "Web root"),
    ("cgi-bin/", "Web CGI directory"),
    (".pem", "Possible private key or certificate"),
    (".key", "Possible private key"),
    ("id_rsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    ("dropbear", "SSH server (Dropbear)"),
    ("host_key", "SSH host key"),
    ("busybox", "BusyBox multi-call binary"),
    ("etc/config/", "Device configuration"),
    ("passwd", "Possible credential file"),
    ("shadow", "Possible credential file"),
    ("credential", "Possible credential file"),
]


def _interesting_reason(path: str) -> str | None:
    normalised = "/" + path.strip("/").lower()
    for marker, reason in _INTERESTING_RULES:
        if marker in normalised:
            return reason
    return None


def _inventory_from_entries(entries: list[dict], fmt: str) -> dict:
    interesting = []
    for entry in entries:
        reason = _interesting_reason(entry["path"])
        if reason:
            interesting.append({"path": entry["path"], "reason": reason})
    return {
        "format": fmt,
        "total_entries": len(entries),
        "entries": entries[:1000],
        "interesting_paths": interesting,
    }


def archive_inventory(data: bytes) -> dict:
    """Inventory tar or zip contents held in memory, if present."""
    # ZIP, possibly embedded at an offset inside the image.
    zip_offsets = [0]
    idx = data.find(b"PK\x03\x04")
    if idx > 0:
        zip_offsets.append(idx)
    for offset in zip_offsets:
        try:
            with zipfile.ZipFile(io.BytesIO(data[offset:])) as archive:
                entries = [{
                    "path": info.filename,
                    "size": info.file_size,
                    "is_dir": info.is_dir(),
                } for info in archive.infolist()]
            if entries:
                result = _inventory_from_entries(entries, "zip")
                result["offset"] = offset
                return result
        except (zipfile.BadZipFile, RuntimeError, OSError):
            pass
    # tar, plain or compressed (gzip, bzip2, xz), possibly embedded.
    tar_offsets = [0]
    ustar = data.find(b"ustar", 257)
    if ustar >= 257:
        tar_offsets.append(ustar - 257)
    for offset in tar_offsets:
        try:
            with tarfile.open(fileobj=io.BytesIO(data[offset:]),
                              mode="r:*") as archive:
                entries = [{
                    "path": member.name,
                    "size": member.size,
                    "is_dir": member.isdir(),
                } for member in archive.getmembers()]
            if entries:
                result = _inventory_from_entries(entries, "tar")
                result["offset"] = offset
                return result
        except (tarfile.TarError, EOFError, OSError, ValueError):
            pass
    return {"format": None, "total_entries": 0, "entries": [],
            "interesting_paths": [],
            "note": "No tar or zip archive could be inventoried in memory. "
                    "Extract the file system first, then inventory the "
                    "extracted tree."}


# --------------------------------------------------------------------------
# QEMU plans and hardware notes
# --------------------------------------------------------------------------

_QEMU = {
    "arm": {
        "emulator": "qemu-system-arm",
        "user_mode": "qemu-arm",
        "commands": [
            ("System emulation (virt machine)",
             "qemu-system-arm -M virt -cpu cortex-a15 -m 512 "
             "-kernel zImage -initrd rootfs.cpio.gz "
             "-append \"console=ttyAMA0 root=/dev/ram\" -nographic"),
            ("User-mode binary execution",
             "qemu-arm -L ./squashfs-root ./squashfs-root/bin/busybox sh"),
            ("User-mode with debugging stub",
             "qemu-arm -g 1234 -L ./squashfs-root "
             "./squashfs-root/usr/sbin/httpd"),
        ],
        "notes": [
            "Use the device tree blob from the firmware with -dtb when "
            "the kernel requires one.",
            "The virt machine provides a PL011 UART on ttyAMA0.",
        ],
    },
    "aarch64": {
        "emulator": "qemu-system-aarch64",
        "user_mode": "qemu-aarch64",
        "commands": [
            ("System emulation (virt machine)",
             "qemu-system-aarch64 -M virt -cpu cortex-a57 -m 1024 "
             "-kernel Image -initrd rootfs.cpio.gz "
             "-append \"console=ttyAMA0 root=/dev/ram\" -nographic"),
            ("User-mode binary execution",
             "qemu-aarch64 -L ./squashfs-root "
             "./squashfs-root/bin/busybox sh"),
        ],
        "notes": ["The virt machine provides a PL011 UART on ttyAMA0."],
    },
    "mips": {
        "emulator": "qemu-system-mips",
        "user_mode": "qemu-mips",
        "commands": [
            ("System emulation (Malta board, big-endian)",
             "qemu-system-mips -M malta -cpu 24Kf -m 256 "
             "-kernel vmlinux -initrd rootfs.cpio.gz "
             "-append \"console=ttyS0 root=/dev/ram\" -nographic"),
            ("User-mode binary execution",
             "qemu-mips -L ./squashfs-root ./squashfs-root/bin/busybox sh"),
            ("User-mode with debugging stub",
             "qemu-mips -g 1234 -L ./squashfs-root "
             "./squashfs-root/usr/sbin/httpd"),
        ],
        "notes": [
            "Confirm endianness from an ELF header before choosing "
            "between mips and mipsel.",
            "The Malta board provides a 16550 UART on ttyS0.",
        ],
    },
    "mipsel": {
        "emulator": "qemu-system-mipsel",
        "user_mode": "qemu-mipsel",
        "commands": [
            ("System emulation (Malta board, little-endian)",
             "qemu-system-mipsel -M malta -cpu 24Kf -m 256 "
             "-kernel vmlinux -initrd rootfs.cpio.gz "
             "-append \"console=ttyS0 root=/dev/ram\" -nographic"),
            ("User-mode binary execution",
             "qemu-mipsel -L ./squashfs-root "
             "./squashfs-root/bin/busybox sh"),
            ("User-mode with debugging stub",
             "qemu-mipsel -g 1234 -L ./squashfs-root "
             "./squashfs-root/usr/sbin/httpd"),
        ],
        "notes": [
            "Confirm endianness from an ELF header before choosing "
            "between mips and mipsel.",
            "The Malta board provides a 16550 UART on ttyS0.",
        ],
    },
    "x86_64": {
        "emulator": "qemu-system-x86_64",
        "user_mode": "qemu-x86_64",
        "commands": [
            ("System emulation",
             "qemu-system-x86_64 -m 1024 -kernel bzImage "
             "-initrd rootfs.cpio.gz "
             "-append \"console=ttyS0 root=/dev/ram\" -nographic"),
            ("Disk image boot",
             "qemu-system-x86_64 -m 1024 -drive "
             "file=firmware.img,format=raw -nographic"),
            ("User-mode binary execution",
             "qemu-x86_64 -L ./rootfs ./rootfs/bin/busybox sh"),
        ],
        "notes": ["Add -enable-kvm on a Linux host for near-native speed."],
    },
    "ppc": {
        "emulator": "qemu-system-ppc",
        "user_mode": "qemu-ppc",
        "commands": [
            ("System emulation (ppce500)",
             "qemu-system-ppc -M ppce500 -cpu e500mc -m 512 "
             "-kernel uImage -initrd rootfs.cpio.gz "
             "-append \"console=ttyS0 root=/dev/ram\" -nographic"),
            ("User-mode binary execution",
             "qemu-ppc -L ./squashfs-root ./squashfs-root/bin/busybox sh"),
        ],
        "notes": [
            "PowerPC firmware is usually big-endian; confirm from an "
            "ELF header.",
        ],
    },
}
_ARCH_ALIASES = {
    "arm": "arm", "armel": "arm", "armhf": "arm", "armv7": "arm",
    "aarch64": "aarch64", "arm64": "aarch64",
    "mips": "mips", "mipsel": "mipsel", "mipsle": "mipsel",
    "x86_64": "x86_64", "amd64": "x86_64", "x64": "x86_64",
    "ppc": "ppc", "powerpc": "ppc", "ppc64": "ppc",
}


def qemu_plan(arch: str) -> dict:
    """Command templates and notes for emulating a firmware architecture."""
    key = _ARCH_ALIASES.get((arch or "").strip().lower())
    if key is None:
        raise ValueError(
            f"Unsupported architecture: {arch}. Supported: "
            + ", ".join(sorted(_QEMU)) + ".")
    spec = _QEMU[key]
    return {
        "architecture": key,
        "emulator": spec["emulator"],
        "user_mode_emulator": spec["user_mode"],
        "installed": bool(shutil.which(spec["emulator"])),
        "commands": [{"name": name, "command": command}
                     for name, command in spec["commands"]],
        "notes": list(spec["notes"]) + [
            "Replace kernel, initrd and rootfs paths with the extracted "
            "firmware components.",
            "Run network services only on an isolated host-only or "
            "user-mode network; do not expose emulated services.",
        ],
    }


def uart_jtag_notes() -> list[str]:
    """Formal notes on UART and JTAG hardware access."""
    return [
        "Identify the board, SoC and flash chip markings before applying "
        "power, and photograph both sides of the board for reference.",
        "UART: locate the serial header (commonly four pins: VCC, TX, "
        "RX, GND). Confirm ground with a continuity test and measure "
        "the idle TX voltage to determine the logic level (3.3 V or "
        "1.8 V are common); never connect a 5 V adapter to a 3.3 V or "
        "1.8 V interface.",
        "UART: connect adapter RX to board TX, adapter TX to board RX, "
        "and ground to ground. Leave the adapter VCC pin disconnected "
        "when the board has its own power supply.",
        "UART: common baud rates are 115200, 57600, 38400 and 9600. "
        "Capture the full boot log; it usually reveals the bootloader, "
        "kernel version, flash layout and root file system location.",
        "UART: interrupt the bootloader (for example U-Boot) only when "
        "authorised, and record the original environment variables "
        "before changing any of them.",
        "JTAG: identify TCK, TMS, TDI, TDO and TRST, and confirm the "
        "reference voltage on VTref before connecting an adapter.",
        "JTAG: use OpenOCD with the correct target configuration to "
        "halt the CPU, read memory and dump flash. Verify dumps by "
        "reading twice and comparing hashes.",
        "Flash: when in-system access is not possible, read SPI or NAND "
        "flash with a programmer matched to the chip voltage. For NAND, "
        "record the spare area and ECC layout; a raw dump without them "
        "may not be directly mountable.",
        "Work on a copy of every dump. Keep the original image "
        "read-only and record its SHA-256 hash before analysis.",
    ]


# --------------------------------------------------------------------------
# Firmware analysis
# --------------------------------------------------------------------------

def _extraction_plan(signatures: list[dict], filename: str) -> list[dict]:
    target = shlex.quote(filename or "firmware.bin")
    plan = [
        {"name": "Identify the image",
         "command": f"file {target}",
         "purpose": "Confirm the container format from magic bytes."},
        {"name": "Scan for embedded components",
         "command": f"binwalk {target}",
         "purpose": "List embedded file systems, kernels and archives."},
        {"name": "Extract embedded components",
         "command": f"binwalk -e {target}",
         "purpose": "Extract recognised components into a directory."},
        {"name": "Entropy profile",
         "command": f"binwalk -E {target}",
         "purpose": "Locate compressed or encrypted regions."},
        {"name": "Printable strings",
         "command": f"strings -n 8 {target}",
         "purpose": "Look for versions, URLs, paths and credentials."},
    ]
    names = {sig["name"] for sig in signatures}
    kinds = {sig["kind"] for sig in signatures}
    for sig in signatures:
        offset = sig["offset"]
        if sig["name"].startswith("SquashFS"):
            plan.append({
                "name": "Extract SquashFS",
                "command": (f"dd if={target} of=squashfs.img bs=1 "
                            f"skip={offset} && unsquashfs squashfs.img"),
                "purpose": f"Carve and extract the SquashFS at offset {offset}.",
            })
            break
    if "JFFS2" in names:
        offset = next(s["offset"] for s in signatures if s["name"] == "JFFS2")
        plan.append({
            "name": "Extract JFFS2",
            "command": (f"dd if={target} of=jffs2.img bs=1 skip={offset} "
                        "&& jefferson jffs2.img -d jffs2-root"),
            "purpose": f"Carve and extract the JFFS2 at offset {offset}.",
        })
    if names & {"UBI", "UBIFS"}:
        plan.append({
            "name": "Extract UBI/UBIFS",
            "command": f"ubireader_extract_images {target}",
            "purpose": "Extract UBI volumes and UBIFS file systems.",
        })
    if "ext2/3/4" in names:
        offset = next(s["offset"] for s in signatures
                      if s["name"] == "ext2/3/4")
        plan.append({
            "name": "Inspect ext file system",
            "command": (f"dd if={target} of=ext.img bs=1 skip={offset} "
                        "&& debugfs -R 'ls -l /' ext.img"),
            "purpose": f"Carve the ext file system at offset {offset} and "
                       "list its root directory without mounting.",
        })
    if "compression" in kinds:
        plan.append({
            "name": "Decompress carved streams",
            "command": "binwalk --dd='.*' " + target,
            "purpose": "Carve every recognised stream for manual "
                       "decompression (gunzip, xz -d, bunzip2, zstd -d).",
        })
    if "uImage" in names:
        plan.append({
            "name": "Inspect uImage header",
            "command": f"mkimage -l {target}",
            "purpose": "Show the U-Boot image type, load address and "
                       "entry point.",
        })
    if "DTB" in names:
        plan.append({
            "name": "Decompile device tree",
            "command": "dtc -I dtb -O dts -o firmware.dts firmware.dtb",
            "purpose": "Recover hardware description and boot arguments.",
        })
    return plan


def analyze_firmware(data: bytes, filename: str = "") -> dict:
    """Analyse firmware bytes: signatures, entropy, plan and inventory."""
    if not data:
        raise ValueError("Firmware data is empty.")
    signatures = scan_signatures(data)
    architectures = []
    for sig in signatures:
        arch = sig.get("architecture")
        if arch and not arch.startswith("unknown") \
                and arch not in architectures:
            architectures.append(arch)
    # MIPS endianness refines the generic architecture label.
    refined = []
    for sig in signatures:
        if sig.get("architecture") == "mips":
            endian = sig.get("details", {}).get("endianness")
            label = "mipsel" if endian == "little" else "mips"
            if label not in refined:
                refined.append(label)
    architectures = [a for a in architectures if a != "mips"] + refined
    inventory = archive_inventory(data)
    ent = _entropy(data)
    findings: list[str] = []
    filesystems = [s for s in signatures if s["kind"] == "filesystem"]
    if filesystems:
        findings.append(
            "File system signature(s) found: "
            + ", ".join(f"{s['name']} at {s['offset_hex']}"
                        for s in filesystems[:10]) + ".")
    if architectures:
        findings.append("Architecture indicated by ELF binaries: "
                        + ", ".join(architectures) + ".")
    if ent > 7.5:
        findings.append(
            "Very high overall entropy: the image is largely compressed "
            "or encrypted.")
    elif ent > 6.5:
        findings.append(
            "High overall entropy, consistent with compressed firmware "
            "components.")
    for item in inventory["interesting_paths"][:20]:
        findings.append(f"Interesting path: {item['path']} ({item['reason']}).")
    if not signatures:
        findings.append(
            "No known firmware signatures found. The image may be "
            "encrypted, obfuscated or in a vendor-specific format; "
            "review the entropy profile and strings.")
    plan = _extraction_plan(signatures, filename)
    result = {
        "filename": filename,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(ent, 4),
        "signatures": signatures,
        "architectures": architectures,
        "extraction_plan": plan,
        "commands": [step["command"] for step in plan],
        "filesystem_inventory": inventory,
        "external_tools": detect_firmware_tools(),
        "uart_jtag_notes": uart_jtag_notes(),
        "findings": findings,
    }
    if architectures:
        try:
            result["qemu_plan"] = qemu_plan(architectures[0])
        except ValueError:
            result["qemu_plan"] = None
    else:
        result["qemu_plan"] = None
    return result


def analyze_firmware_file(path: str | Path) -> dict:
    """Analyse a firmware file on disk."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    result = analyze_firmware(path.read_bytes(), path.name)
    result["path"] = str(path)
    return result
