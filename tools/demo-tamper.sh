#!/usr/bin/env bash
# Demo only: make tampered COPIES of a capture bundle, to show what bcic reports when evidence lies.
# Never touches the live machine, the firmware, the TPM or the original bundle; needs no root.
# Usage: bash tools/demo-tamper.sh BUNDLE OUTDIR
# Writes four bundles into OUTDIR, each one simulated attack:
#   1-forged-record      malware edited the boot record (event log) to hide a swapped boot loader
#   2-forged-and-covered the same, and it also rewrote SHA256SUMS to hide the edit
#   3-swapped-loader     a boot loader on disk was changed after the machine started
#   4-secureboot-lie     the SecureBoot variable now says "off", but the boot record says "on"
set -euo pipefail
src=${1:?usage: demo-tamper.sh BUNDLE OUTDIR}
out=${2:?usage: demo-tamper.sh BUNDLE OUTDIR}
[ -f "$src/manifest.json" ] || { echo "not a bundle folder: $src" >&2; exit 64; }
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
for n in 1-forged-record 2-forged-and-covered 3-swapped-loader 4-secureboot-lie; do
  rm -rf "${out:?}/$n"
  cp -r "$src" "$out/$n"
done

PYTHONPATH="$here/lib" python3 - "$out" <<'PY'
import hashlib, sys
from pathlib import Path
from bcic.parsers.eventlog import EV_EFI_BOOT_SERVICES_APPLICATION, parse

out = Path(sys.argv[1])

def flip(path: Path, at: int) -> None:
    data = bytearray(path.read_bytes())
    data[at] ^= 0x01
    path.write_bytes(bytes(data))

def resum(bundle: Path) -> None:
    """Rewrite SHA256SUMS so it matches the edited files, as a careful attacker would."""
    lines = []
    for f in sorted(p for p in bundle.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(bundle).as_posix()}")
    (bundle / "SHA256SUMS").write_text("\n".join(lines) + "\n")

# 1 and 2: change one bit of the digest the firmware logged for the boot loader (PCR 4).
for name, cover in (("1-forged-record", False), ("2-forged-and-covered", True)):
    b = out / name
    log_path = b / "eventlog" / "binary_bios_measurements"
    log = parse(log_path.read_bytes())
    ev = next(e for e in log.events if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION
              and e.decoded.get("file_path"))
    at = ev.offset + 12 + 2 if log.format == "crypto-agile" else ev.offset + 8
    flip(log_path, at)
    if cover:
        resum(b)
    print(f"{name}: changed the logged digest of {ev.decoded['file_path']} (event {ev.index})")

# 3: change one bit inside the boot loader that actually ran (the PCR 4 file path), then fix the sums.
b = out / "3-swapped-loader"
log = parse((b / "eventlog" / "binary_bios_measurements").read_bytes())
ran = [e.decoded["file_path"].replace("\\", "/").lstrip("/").lower() for e in log.events
       if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION and e.decoded.get("file_path")]
files = {p.relative_to(b / "esp" / "files").as_posix().lower(): p
         for p in (b / "esp" / "files").rglob("*") if p.is_file()}
target = next(files[r] for r in ran if r in files)
flip(target, len(target.read_bytes()) // 2)
resum(b)
print(f"3-swapped-loader: changed one bit in {target.relative_to(b / 'esp' / 'files')}")

# 4: SecureBoot variable now 0 (attribute word kept), then fix the sums.
b = out / "4-secureboot-lie"
var = next((b / "efivars").glob("SecureBoot-*"))
data = bytearray(var.read_bytes())
data[4] = 0
var.write_bytes(bytes(data))
resum(b)
print("4-secureboot-lie: SecureBoot variable set to 0 in the copy")
PY
echo "Analyse each one, for example:  bin/bcic analyse $out/1-forged-record --plain | head -25"
