#!/bin/sh
# Build a Debian package for Djn Phantom (source installation; source-available).
# Output: dist/djn-phantom_<version>_all.deb
set -eu

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VERSION=$(python3 -c "
import sys; sys.path.insert(0, '$SRC_DIR')
from djn_phantom import __version__; print(__version__)")
PKG="djn-phantom_${VERSION}_all"
STAGE="$SRC_DIR/dist/$PKG"

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/lib/djn-phantom" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/share/doc/djn-phantom"

cp -r "$SRC_DIR/djn_phantom" "$STAGE/usr/lib/djn-phantom/"
find "$STAGE" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
cp "$SRC_DIR/README.md" "$SRC_DIR/LICENSE" "$STAGE/usr/share/doc/djn-phantom/"

# Integrity manifest for the packaged files.
PYTHONDONTWRITEBYTECODE=1 python3 -c "
import sys; sys.path.insert(0, '$STAGE/usr/lib/djn-phantom')
from djn_phantom.integrity import write_manifest
write_manifest()
"

cat > "$STAGE/usr/bin/djn-phantom" <<'EOF'
#!/bin/sh
PYTHONPATH="/usr/lib/djn-phantom${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m djn_phantom "$@"
EOF
chmod 755 "$STAGE/usr/bin/djn-phantom"

INSTALLED_SIZE=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: djn-phantom
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.10)
Recommends: python3-cryptography, bubblewrap, tesseract-ocr, steghide
Installed-Size: $INSTALLED_SIZE
Maintainer: Ziad Elbadrashini
Description: CTF operations console for Kali Linux
 Djn Phantom manages CTF challenges from the first file or target IP
 address through to the final writeup: challenge workspace with an
 encrypted flag and loot vault, file triage, a crypto lab, Hack The Box
 style target playbooks, web checklists, static APK autopsy, a Kali tool
 inventory, CTFd integration, competition mode, challenge packs, a safe
 allowlisted terminal, hex lab, hash-cracking queue, advanced playbooks,
 an OOB callback listener, team LAN synchronisation, training mode, a
 dynamic APK lab, an HTTP repeater, OSINT generators, an AI hint ladder,
 signed plugins, a network map, solver recipes, beginner/pro modes,
 a specialist agent panel with a critic, an interactive attack graph,
 a rate-limited credential-reuse matrix, deeper APK automation, a
 steganography laboratory, advanced forensics and firmware analysis,
 advanced cryptography attacks and laboratories, MITRE ATT&CK/CWE
 mapping, spaced-repetition flashcards, a snippet library, OCR,
 Shodan/Censys lookup, a PCAP analyzer, ELF/PE reverse and pwn labs, a
 confirmed web crawler with OpenAPI/GraphQL analysis, a password lab,
 MT19937/LCG/ECC/timing laboratories, offline cloud/container audit,
 IPA autopsy, a printable professional report builder, global search,
 encrypted backup and restore, and writeup generation. Fully local; execution requires explicit
 confirmation.
EOF

mkdir -p "$SRC_DIR/dist"
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
chmod 755 "$STAGE/usr/bin/djn-phantom"
dpkg-deb --build --root-owner-group "$STAGE" "$SRC_DIR/dist/$PKG.deb"
echo "Package built: dist/$PKG.deb"
