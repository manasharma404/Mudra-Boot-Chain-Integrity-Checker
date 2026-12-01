#!/usr/bin/env bash
# Build bcic_VERSION_all.deb (Debian, Ubuntu) from this checkout. Needs dpkg-deb.
# Usage: bash packaging/deb/build.sh [OUTDIR]     Install: sudo apt install ./bcic_1.0.0_all.deb
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$src/packaging/deb}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$src/lib/bcic/__init__.py")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

bash "$src/packaging/install.sh" "$stage"
install -d "$stage/DEBIAN"
cat > "$stage/DEBIAN/control" <<EOF
Package: bcic
Version: $version
Architecture: all
Maintainer: Mana Sharma and Gaurang Goel <noreply@invalid>
Depends: python3 (>= 3.11), python3-cryptography, python3-yaml
Recommends: tpm2-tools, mokutil, cryptsetup-bin, fwupd, libnotify-bin
Suggests: python3-webview
Section: admin
Priority: optional
Homepage: https://github.com/manasharma404/bcic
Description: Boot Chain Integrity Checker (read-only)
 Checks how this Linux machine booted and whether that start can be trusted, explains every result
 in plain words and in full detail, predicts what a Secure Boot update will do, and keeps a
 tamper-evident record of every start. It only reads: firmware, TPM and disk encryption are never
 changed.
EOF
mkdir -p "$out"
dpkg-deb --root-owner-group --build "$stage" "$out/bcic_${version}_all.deb" >/dev/null
echo "$out/bcic_${version}_all.deb"
