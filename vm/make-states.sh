#!/usr/bin/env bash
# Build OVMF variable stores for each rollover state from Microsoft's real certificates.
# Host-side file editing only: nothing here touches this machine's firmware.
# Needs: edk2-ovmf, virt-firmware (virt-fw-vars). Usage: bash vm/make-states.sh
set -euo pipefail
cd "$(dirname "$0")"
OVMF_VARS=${OVMF_VARS:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}   # Arch path; Fedora: /usr/share/edk2/ovmf/OVMF_VARS.fd
C=../knowledge/certs
MS=77fa9abd-0359-4d32-bd60-28f4e78f784b      # Microsoft's owner GUID
mkdir -p out

# Stage 0: the 2011 world. A lab PK, Microsoft's 2011 KEK, the two 2011 db certificates
virt-fw-vars -i "$OVMF_VARS" -o out/vars-2011.fd \
  --enroll-generate "SB Lab Owner" --microsoft-kek none --no-microsoft \
  --add-kek $MS $C/kek-2011.der \
  --add-db  $MS $C/windows-pca-2011.der --add-db $MS $C/uefi-ca-2011.der --sb

# Stages 1-2: add the 2023 KEK and the three 2023 db certificates (= predictor scenario add-2023)
virt-fw-vars -i out/vars-2011.fd -o out/vars-2023.fd \
  --add-kek $MS $C/kek-2023.der \
  --add-db $MS $C/windows-uefi-2023.der --add-db $MS $C/uefi-ca-2023.der \
  --add-db $MS $C/option-rom-2023.der

# Stage 4: revoke the 2011 Windows certificate (the BlackLotus fix)
virt-fw-vars -i out/vars-2023.fd -o out/vars-revoked.fd --add-dbx-cert $MS $C/windows-pca-2011.der

# H1 experiment: revoke UEFI CA 2011. Does a dual-signed shim still boot? (= scenario revoke-uefi-2011)
virt-fw-vars -i out/vars-2023.fd -o out/vars-revoke-uefi2011.fd --add-dbx-cert $MS $C/uefi-ca-2011.der

for v in out/vars-*.fd; do
  echo "== $v"
  virt-fw-vars -i "$v" -p -v | grep -E '^name=(PK|KEK|db|dbx) |subject' || true
done
