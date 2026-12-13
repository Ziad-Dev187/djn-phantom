#!/bin/sh
# Djn Phantom installer for Kali Linux / Debian.
# Usage: ./install.sh [--with-deps] [--prefix /usr/local]
#   --with-deps   also install python3-cryptography via apt (AES-256-GCM backend)
set -eu

PREFIX="/usr/local"
WITH_DEPS=0
while [ $# -gt 0 ]; do
    case "$1" in
        --with-deps) WITH_DEPS=1 ;;
        --prefix) shift; PREFIX="$1" ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIB_DIR="$PREFIX/lib/djn-phantom"
BIN_DIR="$PREFIX/bin"

SUDO=""
if [ ! -w "$PREFIX" ] && [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    else
        echo "Error: $PREFIX is not writable and sudo is unavailable." >&2
        echo "Re-run with --prefix \"\$HOME/.local\" for a user installation." >&2
        exit 1
    fi
fi

if [ "$WITH_DEPS" -eq 1 ]; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "Installing optional dependency: python3-cryptography"
        $SUDO apt-get update -qq
        $SUDO apt-get install -y python3-cryptography
    else
        echo "Warning: apt-get not found; skipping optional dependency." >&2
        echo "The standard-library encryption backend will be used instead." >&2
    fi
fi

echo "Installing Djn Phantom to $LIB_DIR"
$SUDO mkdir -p "$LIB_DIR" "$BIN_DIR"
$SUDO cp -r "$SRC_DIR/djn_phantom" "$LIB_DIR/"
$SUDO cp "$SRC_DIR/README.md" "$SRC_DIR/LICENSE" "$LIB_DIR/" 2>/dev/null || true
$SUDO find "$LIB_DIR" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

# Generate the SHA-256 integrity manifest for the installed files.
$SUDO env PYTHONDONTWRITEBYTECODE=1 python3 -c "
import sys; sys.path.insert(0, '$LIB_DIR')
from djn_phantom.integrity import write_manifest
print('Integrity manifest:', write_manifest())
"

# Launcher
TMP_LAUNCHER=$(mktemp)
cat > "$TMP_LAUNCHER" <<EOF
#!/bin/sh
PYTHONPATH="$LIB_DIR\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m djn_phantom "\$@"
EOF
$SUDO cp "$TMP_LAUNCHER" "$BIN_DIR/djn-phantom"
$SUDO chmod 755 "$BIN_DIR/djn-phantom"
rm -f "$TMP_LAUNCHER"

echo "Installed. Run: djn-phantom --help"
echo "Web interface: djn-phantom serve"
