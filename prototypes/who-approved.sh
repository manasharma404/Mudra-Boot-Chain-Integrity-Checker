#!/usr/bin/env bash
# Name what each EV_EFI_VARIABLE_AUTHORITY event records.
# Usage: ./who-approved.sh < eventlog.yaml
hex2bin() { sed 's/../\\x&/g' | xargs -0 printf '%b'; }
awk '
  /PCRIndex:/             { pcr = $2 }
  /EventType:/            { auth = ($2 == "EV_EFI_VARIABLE_AUTHORITY") }
  auth && /UnicodeName:/  { name = $2 }
  auth && /VariableData:/ { gsub(/"/, "", $2); print pcr, name, $2; auth = 0 }
' | while read -r pcr name hex; do
  case "$name" in
    db)   who=$(printf '%s' "$hex" | tail -c +33 | hex2bin | openssl x509 -inform der -noout -subject 2>/dev/null) ;;
    Shim) who=$(printf '%s' "$hex" | hex2bin | openssl x509 -inform der -noout -subject 2>/dev/null) ;;
    *)    who="value: $(printf '%s' "$hex" | hex2bin | tr -cd '[:print:]')" ;;
  esac
  printf 'PCR %-2s %-15s %s\n' "$pcr" "$name" "${who:-(could not decode)}"
done
