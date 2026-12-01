#!/usr/bin/env bash
# Build bcic-VERSION.noarch.rpm (Fedora) from this checkout. Needs rpmbuild (package rpm-build).
# Usage: bash packaging/rpm/build.sh [OUTDIR]     Install: sudo dnf install ./bcic-1.0.0-1.noarch.rpm
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$src/packaging/rpm}
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
rpmbuild -bb --quiet --define "_topdir $top" --define "bcic_src $src" "$src/packaging/rpm/bcic.spec"
mkdir -p "$out"
cp "$top"/RPMS/noarch/*.rpm "$out/"
ls "$out"/*.rpm
