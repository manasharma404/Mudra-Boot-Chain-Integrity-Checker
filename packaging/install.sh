#!/usr/bin/env bash
# Install bcic's files under DESTDIR, the same way for every package format (Arch, .deb, .rpm).
# Usage: bash packaging/install.sh DESTDIR
#   /usr/lib/bcic/              the code, interface, wording, knowledge pack, report schema
#   /usr/bin/bcic               the command (a link)
#   systemd unit, login notification, man page, licence and documentation
set -euo pipefail
dest=${1:?usage: install.sh DESTDIR}
src=$(cd "$(dirname "$0")/.." && pwd)

install -d "$dest/usr/lib/bcic" "$dest/usr/bin"
cp -r --no-preserve=ownership "$src"/{lib,ui,texts,knowledge,schema} "$dest/usr/lib/bcic/"
find "$dest/usr/lib/bcic" \( -name __pycache__ -o -name '*.pyc' \) -prune -exec rm -rf {} +
install -Dm755 "$src/bin/bcic" "$dest/usr/lib/bcic/bin/bcic"
ln -sfn ../lib/bcic/bin/bcic "$dest/usr/bin/bcic"
install -Dm644 "$src/packaging/systemd/bcic-collect.service" "$dest/usr/lib/systemd/system/bcic-collect.service"
install -Dm644 "$src/packaging/autostart/bcic-notify.desktop" "$dest/etc/xdg/autostart/bcic-notify.desktop"
install -d "$dest/usr/share/man/man1"
gzip -9nc "$src/packaging/man/bcic.1" > "$dest/usr/share/man/man1/bcic.1.gz"
install -Dm644 "$src/COPYING" "$dest/usr/share/licenses/bcic/COPYING"
install -Dm644 -t "$dest/usr/share/doc/bcic" "$src/README.md" \
  "$src"/docs/{SAFETY,ARCHITECTURE,FINDINGS,SPEC,TESTING,TROUBLESHOOTING}.md
