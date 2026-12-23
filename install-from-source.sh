#!/usr/bin/env bash
# Build envi from this checkout and install it.
#
# Usage: ./install-from-source.sh
#   INSTALL_DIR=~/.local/bin ./install-from-source.sh   # install elsewhere
#
# Installs to /usr/local/bin by default, the same place as install.sh, so it
# replaces a release binary installed there.
set -euo pipefail

BIN="envi"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

# Always build from the repo this script lives in, wherever it's run from.
cd "$(dirname "${BASH_SOURCE[0]}")"

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found. Install Rust (stable) from https://rustup.rs and retry."
  exit 1
fi

echo "Building $BIN from source ($(git rev-parse --short HEAD 2>/dev/null || echo "unknown commit"))..."
cargo build --release --locked -p "$BIN"

SRC="target/release/$BIN"

# Install — try without sudo first, fall back to sudo
if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ] || { [ ! -e "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null; }; then
  install -m 755 "$SRC" "$INSTALL_DIR/$BIN"
else
  echo "Sudo required to install to $INSTALL_DIR"
  sudo mkdir -p "$INSTALL_DIR"
  sudo install -m 755 "$SRC" "$INSTALL_DIR/$BIN"
fi

echo "$BIN installed to $INSTALL_DIR/$BIN"

# Warn if another envi earlier in PATH would shadow this one.
FIRST="$(command -v "$BIN" 2>/dev/null || true)"
if [ -n "$FIRST" ] && [ "$FIRST" != "$INSTALL_DIR/$BIN" ]; then
  echo "Note: '$BIN' on your PATH resolves to $FIRST, not $INSTALL_DIR/$BIN."
fi
