#!/usr/bin/env bash
# Regenerates every icon from assets/polso.svg (needs rsvg-convert and magick).
set -euo pipefail
cd "$(dirname "$0")/.."

svg=assets/polso.svg
out=assets/icons
name=polso
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for size in 16 32 48 64 128 256; do
  rsvg-convert -w "$size" -h "$size" "$svg" -o "$tmp/$size.png"
done
mkdir -p "$out"
for size in 48 128 256; do cp "$tmp/$size.png" "$out/$name-$size.png"; done   # Linux hicolor
magick "$tmp"/{16,32,48,64,128,256}.png "$out/$name.ico"                       # Windows
magick "$tmp/128.png" "RGBA:$out/$name-128.rgba"                               # window icon (winit)

echo "Icons written to $out"
