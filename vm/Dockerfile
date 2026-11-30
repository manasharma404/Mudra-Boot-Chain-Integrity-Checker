# Lab rig for the H1 ground truth: real OVMF firmware and a software TPM in QEMU, driven by
# vm/ground-truth.sh. Needs no KVM (QEMU falls back to software emulation) and touches no real
# firmware. Build: docker build -t bcic-vm vm/
FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed python python-cryptography python-yaml python-jsonschema \
      python-pip python-pefile python-setuptools qemu-system-x86 edk2-ovmf swtpm linux busybox \
      sbsigntools efitools openssl \
 && pip install --break-system-packages --no-deps virt-firmware \
 && pacman -Scc --noconfirm
