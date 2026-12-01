#!/usr/bin/env bash
# The approved idea's objective 1 in Bash: read the TPM event log and report every event in PCRs 0-7.
# Pure Bash plus od, no Python. Independent of bcic's Python parser; tests/eventlog.bats checks that
# both agree on every fixture log, event by event.
# Usage: bash tools/bash-eventlog.sh [LOG]   (default: /sys/kernel/security/tpm0/binary_bios_measurements, root)
# Output: one line per event in PCRs 0-7: INDEX PCR TYPE SHA256-DIGEST (or the SHA-1 digest for old logs).
#
# Format (TCG PC Client Platform Firmware Profile): the first event is in the SHA-1 layout
#   PCRIndex u32, EventType u32, Digest[20], EventSize u32, Event[EventSize]
# If its data starts with "Spec ID Event03", the log is crypto-agile: the data lists each algorithm
# (algId u16, digestSize u16) and every later event is
#   PCRIndex u32, EventType u32, Count u32, Count x (algId u16, Digest[size]), EventSize u32, Event
set -euo pipefail
log=${1:-/sys/kernel/security/tpm0/binary_bios_measurements}
[ -r "$log" ] || { echo "bash-eventlog: cannot read $log" >&2; exit 3; }

mapfile -t B < <(od -An -v -tu1 "$log" | tr -s ' ' '\n' | sed '/^$/d')
n=${#B[@]}
u16() { echo $(( B[$1] | B[$1+1] << 8 )); }
u32() { echo $(( B[$1] | B[$1+1] << 8 | B[$1+2] << 16 | B[$1+3] << 24 )); }
hex() { local s="" i; for ((i = $1; i < $1 + $2; i++)); do s+=$(printf '%02x' "${B[i]}"); done; echo "$s"; }
need() { if (( $1 > n )); then echo "bash-eventlog: event at offset $off runs past the end of the log" >&2; exit 0; fi; }

name() {
  case $1 in
    1) echo EV_POST_CODE ;; 3) echo EV_NO_ACTION ;; 4) echo EV_SEPARATOR ;; 5) echo EV_ACTION ;;
    6) echo EV_EVENT_TAG ;; 7) echo EV_S_CRTM_CONTENTS ;; 8) echo EV_S_CRTM_VERSION ;;
    9) echo EV_CPU_MICROCODE ;; 10) echo EV_PLATFORM_CONFIG_FLAGS ;; 11) echo EV_TABLE_OF_DEVICES ;;
    12) echo EV_COMPACT_HASH ;; 13) echo EV_IPL ;; 14) echo EV_IPL_PARTITION_DATA ;;
    15) echo EV_NONHOST_CODE ;; 16) echo EV_NONHOST_CONFIG ;; 17) echo EV_NONHOST_INFO ;;
    18) echo EV_OMIT_BOOT_DEVICE_EVENTS ;;
    2147483649) echo EV_EFI_VARIABLE_DRIVER_CONFIG ;; 2147483650) echo EV_EFI_VARIABLE_BOOT ;;
    2147483651) echo EV_EFI_BOOT_SERVICES_APPLICATION ;; 2147483652) echo EV_EFI_BOOT_SERVICES_DRIVER ;;
    2147483653) echo EV_EFI_RUNTIME_SERVICES_DRIVER ;; 2147483654) echo EV_EFI_GPT_EVENT ;;
    2147483655) echo EV_EFI_ACTION ;; 2147483656) echo EV_EFI_PLATFORM_FIRMWARE_BLOB ;;
    2147483657) echo EV_EFI_HANDOFF_TABLES ;; 2147483658) echo EV_EFI_PLATFORM_FIRMWARE_BLOB2 ;;
    2147483659) echo EV_EFI_HANDOFF_TABLES2 ;; 2147483660) echo EV_EFI_VARIABLE_BOOT2 ;;
    2147483664) echo EV_EFI_HCRTM_EVENT ;; 2147483872) echo EV_EFI_VARIABLE_AUTHORITY ;;
    *) printf 'EV_UNKNOWN_0x%08x\n' "$1" ;;
  esac
}

# The first event, always in the SHA-1 layout.
need 32
off=0; idx=0
pcr=$(u32 0); type=$(u32 4); size=$(u32 28); data=32
need $((data + size))
declare -A DSIZE=()
agile=0
if (( type == 3 && size >= 24 )) && [ "$(hex $data 15)" = "$(printf 'Spec ID Event03' | od -An -tx1 | tr -d ' \n')" ]; then
  agile=1
  count=$(u32 $((data + 24))); p=$((data + 28))
  for ((i = 0; i < count; i++)); do DSIZE[$(u16 $p)]=$(u16 $((p + 2))); p=$((p + 4)); done
fi
(( pcr <= 7 )) && echo "$idx $pcr $(name "$type") $(hex 8 20)"
off=$((data + size)); idx=1

while (( off + 8 <= n )); do
  pcr=$(u32 $off); type=$(u32 $((off + 4)))
  if (( agile )); then
    need $((off + 12)); count=$(u32 $((off + 8))); p=$((off + 12)); digest=""
    for ((i = 0; i < count; i++)); do
      need $((p + 2)); alg=$(u16 $p); s=${DSIZE[$alg]:-}
      [ -n "$s" ] || { echo "bash-eventlog: event $idx uses algorithm $alg not in the Spec ID table" >&2; exit 0; }
      need $((p + 2 + s))
      if (( alg == 11 )) || [ -z "$digest" ]; then digest=$(hex $((p + 2)) "$s"); fi   # 0x000B = SHA-256
      p=$((p + 2 + s))
    done
  else
    p=$((off + 8)); need $((p + 20)); digest=$(hex $p 20); p=$((p + 20))
  fi
  need $((p + 4)); size=$(u32 $p); need $((p + 4 + size))
  (( pcr <= 7 )) && echo "$idx $pcr $(name "$type") $digest"
  off=$((p + 4 + size)); idx=$((idx + 1))
done
