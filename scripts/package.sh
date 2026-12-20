#!/usr/bin/env bash
# Usage: scripts/package.sh [linux|windows]   (default: linux). Everything lands in dist/.
set -euo pipefail
here="$(dirname "$0")"

case "${1:-linux}" in
  linux) "$here/build-appimage.sh" ;;
  windows) "$here/build-windows.sh" ;;
  *) echo "Unknown target: $1 (linux or windows)" >&2; exit 1 ;;
esac
