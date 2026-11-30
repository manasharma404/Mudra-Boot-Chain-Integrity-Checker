#!/usr/bin/env bash
# Walk the EFI_SIGNATURE_LISTs in a UEFI variable file (efivarfs format).
f="$1"
u32()  { od -An -t u4 -j "$1" -N 4 "$f" | tr -d ' '; }
# shellcheck disable=SC2207  # od prints hex bytes only: word splitting is intended, no glob risk
guid() { local b; b=($(od -An -t x1 -j "$1" -N 16 "$f"))
  echo "${b[3]}${b[2]}${b[1]}${b[0]}-${b[5]}${b[4]}-${b[7]}${b[6]}-${b[8]}${b[9]}-${b[10]}${b[11]}${b[12]}${b[13]}${b[14]}${b[15]}"; }
kind() { case "$1" in
  a5c059a1-94e4-4aa7-87b5-ab155c2bf072) echo "X.509 certificate" ;;
  c1c41626-504c-4092-aca9-41f936934328) echo "SHA-256 hash" ;;
  *) echo "other" ;; esac; }
printf 'attributes: 0x%02x\n' "$(u32 0)"
off=4; total=$(stat -c %s "$f")
while [ "$off" -lt "$total" ]; do
  t=$(guid "$off"); lsize=$(u32 $((off+16))); hsize=$(u32 $((off+20))); ssize=$(u32 $((off+24)))
  n=$(( (lsize - 28 - hsize) / ssize ))
  echo "list @ byte $off: $(kind "$t"), $n entries of $ssize bytes, first owner $(guid $((off+28+hsize)))"
  off=$((off + lsize))
done
