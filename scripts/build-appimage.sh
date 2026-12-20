#!/usr/bin/env bash
# Builds dist/polso-x86_64.AppImage. Needs appimagetool on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v appimagetool >/dev/null || {
  echo "appimagetool not found (Arch: paru -S appimagetool-bin)" >&2
  exit 1
}

cargo build --release

appdir=target/AppDir
rm -rf "$appdir"
install -Dm755 target/release/polso "$appdir/usr/bin/polso"
install -Dm644 assets/polso.desktop "$appdir/polso.desktop"
install -Dm644 assets/polso.svg "$appdir/usr/share/icons/hicolor/scalable/apps/polso.svg"
# appimagetool derives .DirIcon from this PNG; it rejects an SVG one.
install -Dm644 assets/icons/polso-256.png "$appdir/polso.png"
ln -s usr/bin/polso "$appdir/AppRun"

mkdir -p dist
# Build aside then rename: the previous AppImage may still be running.
ARCH=x86_64 appimagetool --no-appstream "$appdir" dist/polso-x86_64.AppImage.new
mv -f dist/polso-x86_64.AppImage.new dist/polso-x86_64.AppImage
echo "dist/polso-x86_64.AppImage"
