#!/usr/bin/env bash
# bcic quick capture: copy the read-only evidence of how this machine booted into a
# bundle (format v1, docs/ARCHITECTURE.md) and pack it as a .tar.gz.
#
# It only reads. It writes only to a new temporary directory and the final tarball.
# Left out on purpose: serial numbers, system UUIDs, TPM endorsement certificates,
# MAC addresses, hostnames, LUKS key-slot material.
#
# Usage:  sudo bash tools/quick-capture.sh [--redact] [-o OUTPUT_DIR]
#   --redact   also drop Boot#### entries, the boot ID, the kernel command line and UUIDs in tool output
#   -o DIR     where to put the tarball (default: the invoking user's home directory)
#
# For the operating-system guarantee (firmware variables mounted read-only while capturing),
# use `sudo bin/bcic capture -o DIR` instead: ProtectKernelTunables alone was not enough on
# a recent Arch systemd (docs/ARCHITECTURE.md, "Bundle format v1").

set -u
umask 022
export LC_ALL=C
export TPM2TOOLS_TCTI="${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}"

VERSION="1.0"
REDACT=0
DEST=""

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --redact) REDACT=1 ;;
    -o) shift; DEST="${1:-}" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Run it with sudo: the firmware event log is readable only by root." >&2
  exit 1
fi

if [ -z "$DEST" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    DEST=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  else
    DEST="$PWD"
  fi
fi
[ -d "$DEST" ] || { echo "Output directory does not exist: $DEST" >&2; exit 1; }

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="bcic-capture-$STAMP"
WORK=$(mktemp -d /tmp/bcic-capture.XXXXXX) || exit 1
OUT="$WORK/$NAME"
mkdir -p "$OUT"/{eventlog,pcrs,efivars,tpm,esp/files,system,luks,fwupd}
: > "$OUT/errors.txt"
trap 'rm -rf "$WORK"' EXIT

err()  { printf '%s\t%s\n' "$1" "$2" >> "$OUT/errors.txt"; }
have() { command -v "$1" >/dev/null 2>&1; }

# copy SRC DST: byte-for-byte copy of a readable file, or a line in errors.txt
copy() {
  if [ ! -r "$1" ]; then err "$1" "missing or unreadable"; return 1; fi
  if ! cat -- "$1" > "$2" 2>/dev/null; then err "$1" "read failed"; rm -f -- "$2"; return 1; fi
}

# run FILE CMD...: save a read-only command's output, with a timeout
run() {
  local f="$1"; shift
  if ! have "$1"; then err "$1" "not installed"; return; fi
  timeout 30 "$@" > "$f" 2>/dev/null < /dev/null
  local rc=$?
  [ "$rc" -eq 0 ] || err "$*" "exit status $rc"
  [ -s "$f" ] || rm -f -- "$f"
}

scrub_uuids() { sed -E 's/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/<uuid>/g'; }

echo "bcic quick capture $VERSION: reading only. This takes under a minute."

# --- event logs ---------------------------------------------------------------
copy /sys/kernel/security/tpm0/binary_bios_measurements "$OUT/eventlog/binary_bios_measurements"
[ -e /run/log/systemd/tpm2-measure.log ] && copy /run/log/systemd/tpm2-measure.log "$OUT/eventlog/tpm2-measure.log"

# --- PCR values -----------------------------------------------------------------
banks=0
for d in /sys/class/tpm/tpm0/pcr-*; do
  [ -d "$d" ] || continue
  bank=${d##*/pcr-}
  for i in $(seq 0 23); do
    [ -r "$d/$i" ] && printf '%s %s\n' "$i" "$(tr -d '\n' < "$d/$i")"
  done > "$OUT/pcrs/$bank.txt"
  banks=$((banks + 1))
done
if [ "$banks" -eq 0 ]; then
  run "$OUT/pcrs/tpm2_pcrread.txt" tpm2_pcrread
fi

# --- firmware variables ---------------------------------------------------------
EV=/sys/firmware/efi/efivars
efi=false
nvars=0
if [ -d "$EV" ]; then
  efi=true
  names="SecureBoot SetupMode AuditMode DeployedMode PK KEK db dbx dbt dbr PKDefault KEKDefault dbDefault dbxDefault MokListRT MokListXRT MokListTrustedRT SbatLevelRT BootCurrent BootOrder LoaderInfo LoaderFirmwareInfo LoaderFirmwareType LoaderEntrySelected LoaderTpm2ActivePcrBanks StubInfo"
  for n in $names; do
    for f in "$EV/$n"-*; do
      [ -e "$f" ] || continue
      copy "$f" "$OUT/efivars/${f##*/}" && nvars=$((nvars + 1))
    done
  done
  if [ "$REDACT" -eq 0 ]; then
    for f in "$EV"/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-*; do
      [ -e "$f" ] || continue
      copy "$f" "$OUT/efivars/${f##*/}" && nvars=$((nvars + 1))
    done
  fi
  stat -f -c 'block_size=%S total_blocks=%b free_blocks=%f available_blocks=%a' "$EV" > "$OUT/efivars/space.txt" 2>/dev/null \
    || err "$EV" "statfs failed"
else
  err /sys/firmware/efi "not booted in UEFI mode"
fi

# --- TPM capabilities (never endorsement certificates) -----------------------------
for c in algorithms pcrs properties-fixed; do
  run "$OUT/tpm/getcap-$c.txt" tpm2_getcap "$c"
done

# --- boot programs on the EFI system partition -------------------------------------
esp=""
if have bootctl; then esp=$(bootctl --print-esp-path 2>/dev/null || true); fi
if [ -z "$esp" ]; then
  for m in /efi /boot/efi /boot; do
    if [ "$(findmnt -n -o FSTYPE --target "$m" 2>/dev/null)" = "vfat" ]; then esp="$m"; break; fi
  done
fi
nesp=0
if [ -n "$esp" ] && [ -d "$esp" ]; then
  total=0
  cap=$((256 * 1024 * 1024))
  printf 'path\tsize\tsha256\n' > "$OUT/esp/files.tsv"
  while IFS= read -r -d '' f; do
    [ "$(head -c 2 -- "$f" 2>/dev/null)" = "MZ" ] || continue
    rel=${f#"$esp"/}
    size=$(stat -c %s -- "$f")
    sum=$(sha256sum -- "$f" | cut -d' ' -f1)
    printf '%s\t%s\t%s\n' "$rel" "$size" "$sum" >> "$OUT/esp/files.tsv"
    if [ $((total + size)) -le "$cap" ]; then
      mkdir -p "$OUT/esp/files/$(dirname -- "$rel")"
      copy "$f" "$OUT/esp/files/$rel" && total=$((total + size)) && nesp=$((nesp + 1))
    else
      err "$f" "not copied: over the 256 MB bundle cap (hash recorded in files.tsv)"
    fi
  done < <(find "$esp" -xdev -type f -size -128M -print0 2>/dev/null)
  printf '%s\n' "$esp" > "$OUT/esp/mountpoint.txt"
else
  err "ESP" "EFI system partition not found at /efi, /boot/efi or /boot"
fi

# --- system facts -------------------------------------------------------------------
copy /etc/os-release "$OUT/system/os-release"
uname -s -r -v -m > "$OUT/system/uname.txt"
[ "$REDACT" -eq 0 ] && copy /proc/cmdline "$OUT/system/cmdline.txt"
for k in sys_vendor product_name product_version product_family board_vendor board_name bios_vendor bios_version bios_date bios_release chassis_type; do
  [ -r "/sys/class/dmi/id/$k" ] && printf '%s=%s\n' "$k" "$(cat "/sys/class/dmi/id/$k" 2>/dev/null)"
done > "$OUT/system/dmi.txt"
if have journalctl; then
  journalctl -k -b -o cat --no-pager 2>/dev/null | grep -iE 'secure ?boot|lockdown|tpm|efi:' | head -300 > "$OUT/system/kernel-sb.txt"
else
  dmesg 2>/dev/null | grep -iE 'secure ?boot|lockdown|tpm|efi:' | head -300 > "$OUT/system/kernel-sb.txt"
fi
[ -s "$OUT/system/kernel-sb.txt" ] || err "kernel log" "no Secure Boot lines found or log unreadable"
[ -r /sys/kernel/security/lockdown ] && copy /sys/kernel/security/lockdown "$OUT/system/lockdown.txt"
run "$OUT/system/mokutil-sb-state.txt" mokutil --sb-state
if have bootctl; then
  if [ "$REDACT" -eq 1 ]; then
    timeout 30 bootctl status --no-pager 2>/dev/null < /dev/null | scrub_uuids > "$OUT/system/bootctl-status.txt"
  else
    run "$OUT/system/bootctl-status.txt" bootctl status --no-pager
  fi
fi
lsblk -o NAME,TYPE,FSTYPE,PARTTYPE,SIZE,MOUNTPOINT > "$OUT/system/lsblk.txt" 2>/dev/null || err lsblk "failed"

# --- disk encryption: token lines only, never key-slot material ---------------------
nluks=0
if have cryptsetup; then
  while read -r dev fstype; do
    [ "$fstype" = "crypto_LUKS" ] || continue
    safe=$(printf '%s' "${dev#/dev/}" | tr '/' '_')
    timeout 30 cryptsetup luksDump "$dev" 2>/dev/null < /dev/null | awk '
      /^Tokens:/   { t = 1; print; next }
      /^Digests:/  { t = 0 }
      t && /^[[:space:]]+[0-9]+: / { print; next }
      t && /(tpm2-hash-pcrs|tpm2-pcr-bank|tpm2-pubkey-pcrs|tpm2-primary-alg|tpm2-pin|tpm2-salt|tpm2-srk|Keyslot)/ { print }
    ' > "$OUT/luks/$safe.tokens.txt"
    nluks=$((nluks + 1))
  done < <(lsblk -rno PATH,FSTYPE 2>/dev/null)
fi

# --- fwupd's view (read-only commands only; serial numbers removed) -----------------
if have fwupdmgr; then
  for c in security get-devices; do
    timeout 60 fwupdmgr "$c" --json < /dev/null 2>/dev/null \
      | sed -E 's/("Serial"[[:space:]]*:[[:space:]]*)"[^"]*"/\1"(removed)"/' > "$OUT/fwupd/$c.json"
    [ -s "$OUT/fwupd/$c.json" ] || { rm -f "$OUT/fwupd/$c.json"; err "fwupdmgr $c" "failed or no output"; }
  done
else
  err fwupdmgr "not installed"
fi

# --- manifest and checksums ----------------------------------------------------------
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
[ "$REDACT" -eq 1 ] && boot_id="redacted"
tpm=false
if [ -e /dev/tpmrm0 ] || [ -e /dev/tpm0 ]; then tpm=true; fi
redacted=false
if [ "$REDACT" -eq 1 ]; then redacted=true; fi
cat > "$OUT/manifest.json" <<EOF
{
  "format": "bcic-bundle",
  "version": 1,
  "created_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "tool": "quick-capture $VERSION",
  "boot_id": "$boot_id",
  "kernel": "$(uname -r)",
  "redacted": $redacted,
  "efi": $efi,
  "tpm": $tpm
}
EOF
# shellcheck disable=SC2094  # find skips SHA256SUMS by name, so the file is never read while written
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )

tar -C "$WORK" -czf "$DEST/$NAME.tar.gz" "$NAME" || { echo "Could not write $DEST/$NAME.tar.gz" >&2; exit 1; }
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  chown "$SUDO_USER": "$DEST/$NAME.tar.gz" 2>/dev/null || true
fi

nerr=$(wc -l < "$OUT/errors.txt")
echo "Done: $DEST/$NAME.tar.gz"
echo "  UEFI: $efi   TPM: $tpm   PCR banks: $banks   variables: $nvars   ESP programs: $nesp   LUKS volumes: $nluks"
echo "  $nerr sources could not be read (listed in errors.txt inside the bundle)."
