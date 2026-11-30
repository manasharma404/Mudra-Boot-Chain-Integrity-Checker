#!/usr/bin/env bash
# Which Microsoft Secure Boot certificates does this firmware trust? Read-only.
has() { mokutil "--$1" 2>/dev/null | grep -q "$2" && echo yes || echo no; }
row() { printf '%-4s %-40s %s\n' "$1" "$2" "$3"; }
row LIST CERTIFICATE PRESENT
row KEK "Microsoft Corporation KEK CA 2011"     "$(has kek 'KEK CA 2011')"
row KEK "Microsoft Corporation KEK 2K CA 2023"  "$(has kek 'KEK 2K CA 2023')"
row db  "Microsoft Windows Production PCA 2011" "$(has db 'Windows Production PCA 2011')"
row db  "Windows UEFI CA 2023"                  "$(has db 'Windows UEFI CA 2023')"
row db  "Microsoft Corporation UEFI CA 2011"    "$(has db 'Microsoft Corporation UEFI CA 2011')"
row db  "Microsoft UEFI CA 2023"                "$(has db 'Microsoft UEFI CA 2023')"
row db  "Microsoft Option ROM UEFI CA 2023"     "$(has db 'Option ROM UEFI CA 2023')"
mokutil --pk 2>/dev/null | grep -qi "DO NOT TRUST" && echo "WARNING: test Platform Key (see PKfail)"
exit 0
