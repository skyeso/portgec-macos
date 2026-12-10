#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"
ARCH="$(uname -m)"
APP_DIR="build/Portgeç.app"

rm -rf build
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp Info.plist "$APP_DIR/Contents/Info.plist"
cp AppIcon.icns "$APP_DIR/Contents/Resources/AppIcon.icns"
printf "APPL????" > "$APP_DIR/Contents/PkgInfo"

swiftc -O \
    -target "${ARCH}-apple-macos12.0" \
    -framework AppKit \
    Sources/main.swift \
    -o "$APP_DIR/Contents/MacOS/Portgec"

codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true
echo "Derleme tamamlandı: $APP_DIR"
