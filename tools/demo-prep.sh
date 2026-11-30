#!/usr/bin/env bash
# Build everything the demo shows (docs/DEMO.md) into demo/: self-contained pages that open in any
# browser with nothing running, so they are also the fallback if a command fails on the day.
# Run from anywhere in the repository: bash tools/demo-prep.sh
# Needs the teammate's captures in captures/ and, for the lab step, a run of vm/ground-truth.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=demo
FIRST=captures/teammate-arch-20261130T111951Z.tar.gz
SECOND=captures/teammate-b2-20261130T151512Z
AFTER=captures/teammate-after-reboot-20261130T164105Z
LAB=vm/work/runs/add-2023
step() { echo "== $*"; }

for c in "$FIRST" "$SECOND" "$AFTER"; do
  [ -e "$c" ] || { echo "demo-prep: missing $c (copy the teammate's captures into captures/)" >&2; exit 1; }
done
rm -rf "$OUT"
mkdir -p "$OUT"

step "History of the teammate's three captured starts"
for c in "$FIRST" "$SECOND" "$AFTER"; do bin/bcic history --dir "$OUT/history" add "$c" >/dev/null; done
bin/bcic history --dir "$OUT/history" verify

step "1-2. The teammate's laptop: plain, expert and history views"
bin/bcic report "$AFTER" --history "$OUT/history" -o "$OUT/1-teammate.html" || true
bin/bcic analyse "$AFTER" --expert -o "$OUT/2-teammate-expert.txt" || true

step "3a. What if: the teammate's laptop, revoking UEFI CA 2011"
bin/bcic predict "$AFTER" --scenario revoke-uefi-2011 --html -o "$OUT/3a-whatif-teammate.html" || true

step "3b. What if: a sample machine whose disk unlocks with the TPM (synthetic: test fixtures)"
PYTHONPATH=lib:tests python3 - "$OUT/luks-sample" <<'PY'
import sys
from pathlib import Path
from bundles import GLOBAL, complete, efivar_file, fixture_files, write_dir
from bcic.parsers.eventlog import parse
# A disk whose LUKS token unlocks with the TPM against PCR 7 (the token lines bcic captures).
TPM_TOKEN = (b"Tokens:\n  0: systemd-tpm2\n\ttpm2-hash-pcrs:   7\n\ttpm2-pcr-bank:    sha256\n"
             b"\ttpm2-pubkey-pcrs: n/a\n\ttpm2-primary-alg: ecc\n\ttpm2-pin:         false\n\tKeyslot:    1\n"
             b"  1: systemd-recovery\n\tKeyslot:    2\n")
files = fixture_files()
log = parse(files["eventlog/binary_bios_measurements"])
def measured(name):
    return [e for e in log.events if e.pcr == 7 and e.type == 0x80000001
            and e.decoded.get("variable_name") == name][-1].decoded["variable_data"]
for n, g in (("PK", GLOBAL), ("KEK", GLOBAL), ("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
             ("dbx", "d719b2cb-3d3a-4596-a3bc-dad00e67656f")):
    files[f"efivars/{n}-{g}"] = efivar_file(measured(n))
files["luks/nvme0n1p2.tokens.txt"] = TPM_TOKEN
write_dir(Path(sys.argv[1]), complete(files))
PY
bin/bcic predict "$OUT/luks-sample" --scenario add-2023 --html -o "$OUT/3b-whatif-luks-sample.html" || true

if [ -d "$LAB-before/bundle" ] && [ -d "$LAB-after/bundle" ]; then
  step "3c. The lab VM: predicted PCR 7, then what OVMF really recorded after the update"
  bin/bcic predict "$LAB-before/bundle" --scenario add-2023 --html -o "$OUT/3c-whatif-lab.html" || true
  bin/bcic predict "$LAB-before/bundle" --scenario add-2023 --json -o "$OUT/3c-lab-prediction.json" || true
  python3 -c "import json,sys; print(next(r['predicted'] for r in json.load(open(sys.argv[1]))['prediction']['pcr7'] if r['bank'] == 'sha256'))" \
    "$OUT/3c-lab-prediction.json" > "$OUT/3c-lab-predicted-pcr7.txt"
  awk '$1 == 7 {print $2}' "$LAB-after/bundle/pcrs/sha256.txt" > "$OUT/3c-lab-actual-pcr7.txt"
  if cmp -s "$OUT/3c-lab-predicted-pcr7.txt" "$OUT/3c-lab-actual-pcr7.txt"; then echo "   predicted = actual"; else echo "   MISMATCH" >&2; fi
else
  echo "   no lab run in vm/work: run vm/ground-truth.sh first (vm/results.tsv still shows the last result)"
fi

step "5. Safety evidence from the teammate's capture"
cp "$AFTER/system/efivars-mount.txt" "$OUT/5-efivars-mount.txt"
grep '"sandbox"' "$AFTER/manifest.json" > "$OUT/5-sandbox.txt"
cat "$OUT/5-efivars-mount.txt" "$OUT/5-sandbox.txt"

step "Ready"
ls -1 "$OUT"
