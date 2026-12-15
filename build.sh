#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"

ARCH=$(uname -m)
APP_DIR="build/Portgeç.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR"

cp Info.plist "$CONTENTS_DIR/Info.plist"

swiftc -O \
    -target "${ARCH}-apple-macos13.0" \
    -framework Cocoa \
    -framework IOKit \
    -framework DiskArbitration \
    -framework ServiceManagement \
    Sources/main.swift \
    -o "$MACOS_DIR/Portgec"

codesign --force --sign - "$APP_DIR" >/dev/null 2>&1 || true
xattr -cr "$APP_DIR"
