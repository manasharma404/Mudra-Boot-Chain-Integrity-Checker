#!/usr/bin/env bash
# Boot a live ISO on one rollover state with Secure Boot on and a fresh software TPM.
# Usage: bash vm/run-vm.sh 2011|2023|revoked|revoke-uefi2011 path/to/live.iso
# Inside the VM:  sudo mount -t 9p -o trans=virtio,version=9p2000.L share /mnt
#                 sudo bash /mnt/quick-capture.sh -o /mnt      (the tarball appears in vm/share/)
# Needs: qemu (with KVM and virtfs), swtpm, edk2-ovmf; your user in the kvm group.
set -euo pipefail
cd "$(dirname "$0")"
STATE=${1:?state: 2011, 2023, revoked or revoke-uefi2011}
ISO=${2:?path to a live ISO that ships shim (Fedora or Ubuntu)}
OVMF_CODE=${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd}
[ -f "out/vars-$STATE.fd" ] || { echo "Run vm/make-states.sh first." >&2; exit 1; }

RUN=$(mktemp -d "run-$STATE.XXXX")
cp "out/vars-$STATE.fd" "$RUN/vars.fd"            # QEMU writes to the store: boot a copy
mkdir -p share && cp ../tools/quick-capture.sh share/
swtpm socket --tpm2 --tpmstate dir="$RUN" --ctrl type=unixio,path="$RUN/swtpm.sock",terminate --daemon
sleep 0.5

qemu-system-x86_64 -enable-kvm -m 4G -machine q35,smm=on \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE" \
  -drive if=pflash,format=raw,unit=1,file="$RUN/vars.fd" \
  -chardev socket,id=chrtpm,path="$RUN/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  -virtfs local,path="$PWD/share",mount_tag=share,security_model=mapped-xattr \
  -cdrom "$ISO"
echo "VM state and TPM kept in vm/$RUN (delete when done)."
