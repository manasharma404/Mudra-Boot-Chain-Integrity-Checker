#!/usr/bin/env bash
# H1 ground truth: does bcic's prediction match what real firmware (OVMF) does?
#
# For each scenario: boot a lab VM (OVMF with Secure Boot on, a fresh software TPM) on the "before"
# variable store. The VM captures a bcic bundle, applies the scenario's update the way real updates
# arrive (a signed append write from the operating system, so OVMF's own code merges and drops
# duplicates), and powers off. Boot again and capture what the firmware recorded. bcic predicts PCR 7
# from the "before" bundle twice: from the update file, and from the variable bytes the VM really
# ended up with, so a layout difference is not mistaken for a model error. One row per scenario goes
# to vm/results.tsv.
#
# Microsoft's real certificates sit in KEK, db and dbx as each scenario says. We cannot sign with
# Microsoft's keys, so the lab owns PK and a second KEK (to sign the updates), and two lab CAs sign the
# boot image: A stands in for UEFI CA 2011, B for UEFI CA 2023.
#
# Only virtual machines are written to (docs/SAFETY.md). Runs wherever Docker does; KVM is optional:
#   docker build -t bcic-vm vm/
#   docker run --rm -v "$PWD:/src" -w /src bcic-vm bash vm/ground-truth.sh
# Without KVM each boot takes a few minutes. ONLY=name runs one scenario.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
W=$ROOT/vm/work
RT=$(mktemp -d)                                  # sockets, TPM state, initramfs: off any shared folder
trap 'rm -rf "$RT"' EXIT
OVMF_CODE=${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}
KERNEL=${KERNEL:-$(find /usr/lib/modules -maxdepth 2 -name vmlinuz | sort | tail -n 1)}
TIMEOUT=${TIMEOUT:-300}                          # seconds per boot (a good one takes about a minute)
ONLY=${ONLY:-}
C=$ROOT/knowledge/certs
MS=77fa9abd-0359-4d32-bd60-28f4e78f784b          # Microsoft's owner GUID
GLOBAL=8be4df61-93ca-11d2-aa0d-00e098032b8c
IMGDB=d719b2cb-3d3a-4596-a3bc-dad00e67656f
GAVE_UP='Shell> |No bootable option|Boot Manager Menu|Access Denied|Security Violation'

lab() { PYTHONPATH="$ROOT/lib" python3 "$ROOT/vm/lab.py" "$@"; }

for t in qemu-system-x86_64 swtpm virt-fw-vars sbsign sign-efi-sig-list openssl busybox python3; do
  command -v "$t" >/dev/null || { echo "ground-truth: missing $t (vm/Dockerfile lists what to install)" >&2; exit 69; }
done
for f in "$OVMF_CODE" "$OVMF_VARS" "$KERNEL"; do
  [ -f "$f" ] || { echo "ground-truth: missing $f" >&2; exit 69; }
done
LAB=$(lab owner)
rm -rf "$W"
mkdir -p "$W/keys" "$W/stores" "$W/runs" "$RT/initrd/updates"
{
  echo "$(pacman -Q edk2-ovmf 2>/dev/null || echo "OVMF $OVMF_CODE"); $(qemu-system-x86_64 --version | head -n 1);"
  echo "$(swtpm --version | head -n 1); kernel $(basename "$(dirname "$KERNEL")"); KVM $([ -w /dev/kvm ] && echo yes || echo no)"
} | tr '\n' ' ' > "$W/versions.txt"

# --- 1. lab keys -------------------------------------------------------------------------------------
cert() {   # cert NAME "Common Name"
  openssl req -new -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 -subj "/CN=$2" \
    -keyout "$W/keys/$1.key" -out "$W/keys/$1.crt" 2>/dev/null
  openssl x509 -in "$W/keys/$1.crt" -outform DER -out "$W/keys/$1.der"
}
cert pk "bcic lab PK"
cert kek "bcic lab KEK"
cert a "bcic lab CA A (stands in for UEFI CA 2011)"
cert b "bcic lab CA B (stands in for UEFI CA 2023)"

# --- 2. boot images: the distribution's kernel signed by A, and signed by A then B ---------------------
sbsign --key "$W/keys/a.key" --cert "$W/keys/a.crt" --output "$W/kernel-a.efi" "$KERNEL" 2>/dev/null
sbsign --detached --key "$W/keys/b.key" --cert "$W/keys/b.crt" --output "$W/b.p7" "$W/kernel-a.efi" 2>/dev/null
lab dualsign "$W/kernel-a.efi" "$W/b.p7" "$W/kernel-ab.efi"

# --- 3. updates, signed for an append write: PK signs KEK changes, the lab KEK signs db and dbx -------
lab esl "$W/kek-2023.esl" ms kek-2023
lab esl "$W/db-2023.esl" ms windows-uefi-2023 uefi-ca-2023 option-rom-2023
lab esl "$W/uefi-2011.esl" ms uefi-ca-2011
lab esl "$W/windows-2011.esl" ms windows-pca-2011
lab esl "$W/lab-a.esl" lab "$W/keys/a.der"
lab esl "$W/lab-b.esl" lab "$W/keys/b.der"
update() {   # update SCENARIO ORDER VAR GUID SIGNER ESL: one efivarfs write for the VM
  local d="$RT/initrd/updates/$1"
  mkdir -p "$d"
  sign-efi-sig-list -a -k "$W/keys/$5.key" -c "$W/keys/$5.crt" "$3" "$6" "$W/$1-$3.auth" >/dev/null
  # attributes 0x67: non-volatile, boot and runtime access, time-based authenticated, append
  { printf '\147\000\000\000'; cat "$W/$1-$3.auth"; } > "$d/$2_$3-$4"
}
update add-2023 1 KEK "$GLOBAL" pk "$W/kek-2023.esl"
update add-2023 2 db "$IMGDB" kek "$W/db-2023.esl"
update revoke-uefi-2011 1 dbx "$IMGDB" kek "$W/uefi-2011.esl"
update revoke-windows-pca-2011 1 dbx "$IMGDB" kek "$W/windows-2011.esl"
update add-duplicate 1 db "$IMGDB" kek "$W/uefi-2011.esl"
update revoke-a-dual 1 dbx "$IMGDB" kek "$W/lab-a.esl"
update revoke-b-dual 1 dbx "$IMGDB" kek "$W/lab-b.esl"

# --- 4. the VM's initramfs: static busybox, vm/lab-init.sh as /init, the updates ----------------------
mkdir -p "$RT/initrd/bin" "$RT/initrd/dev" "$RT/initrd/proc" "$RT/initrd/sys" "$RT/initrd/tmp"
cp "$(command -v busybox)" "$RT/initrd/bin/busybox"
cp vm/lab-init.sh "$RT/initrd/init"
chmod 755 "$RT/initrd/init" "$RT/initrd/bin/busybox"
( cd "$RT/initrd" && find . | busybox cpio -o -H newc 2>/dev/null ) > "$RT/initrd.img"

# --- 5. variable stores, made on the host: the 2011 world and the 2023 world ---------------------------
virt-fw-vars -i "$OVMF_VARS" -o "$W/stores/2011.fd" --set-pk "$LAB" "$W/keys/pk.der" \
  --add-kek "$MS" "$C/kek-2011.der" --add-kek "$LAB" "$W/keys/kek.der" \
  --add-db "$MS" "$C/windows-pca-2011.der" --add-db "$MS" "$C/uefi-ca-2011.der" \
  --add-db "$LAB" "$W/keys/a.der" --add-db "$LAB" "$W/keys/b.der" --sb >/dev/null
virt-fw-vars -i "$W/stores/2011.fd" -o "$W/stores/2023.fd" --add-kek "$MS" "$C/kek-2023.der" \
  --add-db "$MS" "$C/windows-uefi-2023.der" --add-db "$MS" "$C/uefi-ca-2023.der" \
  --add-db "$MS" "$C/option-rom-2023.der" >/dev/null

# --- 6. one boot: returns 0 if the VM captured a bundle ---------------------------------------------
boot() {   # boot NAME STORE IMAGE [APPLY] -> vm/work/runs/NAME/{bundle/,serial.log,vars.fd}
  local r="$W/runs/$1" t="$RT/$1" accel=tcg q s=0
  mkdir -p "$r" "$t"
  cp "$2" "$t/vars.fd"
  truncate -s 16M "$t/out.img"
  [ -w /dev/kvm ] && accel=kvm
  swtpm socket --tpm2 --tpmstate dir="$t" --ctrl type=unixio,path="$t/swtpm.sock",terminate --daemon
  qemu-system-x86_64 -machine q35,smm=on -accel "$accel" -m 768 -no-reboot -display none -monitor none -nic none \
    -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1 \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,unit=1,file="$t/vars.fd" \
    -chardev socket,id=chrtpm,path="$t/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis,tpmdev=tpm0 -drive file="$t/out.img",format=raw,if=virtio \
    -kernel "$3" -initrd "$RT/initrd.img" -append "console=ttyS0 panic=-1 bcic.lab=1${4:+ bcic.apply=$4}" \
    -serial file:"$r/serial.log" &
  q=$!
  while kill -0 "$q" 2>/dev/null; do
    if [ "$s" -ge "$TIMEOUT" ] || grep -qaE "$GAVE_UP" "$r/serial.log" 2>/dev/null; then
      kill "$q" 2>/dev/null || true             # the firmware did not start the image
      break
    fi
    sleep 5
    s=$((s + 5))
  done
  wait "$q" 2>/dev/null || true
  cp "$t/vars.fd" "$r/vars.fd"
  mkdir -p "$r/bundle"
  if ! tar -xf "$t/out.img" -C "$r/bundle" 2>/dev/null || [ ! -f "$r/bundle/manifest.json" ]; then
    rm -rf "$r/bundle"
    return 1
  fi
  # The boot program came from QEMU's kernel loader, not a disk: add it as the bundle's ESP file.
  mkdir -p "$r/bundle/esp/files"
  cp "$3" "$r/bundle/esp/files/kernel"
  printf 'kernel\t%s\t%s\n' "$(stat -c %s "$3")" "$(sha256sum < "$3" | cut -d' ' -f1)" > "$r/bundle/esp/files.tsv"
  ( cd "$r/bundle" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
}

# --- 7. scenarios: before -> apply -> after, then both predictions -----------------------------------
scenario() {   # scenario NAME STORE IMAGE LABEL PREDICT-ARGS...
  local name=$1 store=$2 image=$3 label=$4 d="$W/$1"
  shift 4
  [ -z "$ONLY" ] || [ "$ONLY" = "$name" ] || return 0
  mkdir -p "$d"
  printf '{"scenario": "%s", "image": "%s"}\n' "$name" "$label" > "$d/meta.json"
  echo "== $name: booting the before state" >&2
  if ! boot "$name-before" "$store" "$image" "$name"; then
    echo "   the before state did not capture: see vm/work/runs/$name-before/serial.log" >&2
    return 0
  fi
  grep -a "BCIC: " "$W/runs/$name-before/serial.log" | tr -d '\r' > "$d/applied.txt" || true
  sed 's/^/   /' "$d/applied.txt" >&2
  echo "== $name: booting the after state" >&2
  boot "$name-after" "$W/runs/$name-before/vars.fd" "$image" || echo "   it did not boot" >&2
  bin/bcic predict "$W/runs/$name-before/bundle" "$@" --json -o "$d/pred-update.json" || true
  if [ -d "$W/runs/$name-after/bundle" ]; then
    bin/bcic predict "$W/runs/$name-before/bundle" --vars-from "$W/runs/$name-after/bundle" \
      --json -o "$d/pred-vars.json" || true
  fi
}
scenario add-2023 "$W/stores/2011.fd" "$W/kernel-a.efi" A --scenario add-2023
scenario revoke-uefi-2011 "$W/stores/2023.fd" "$W/kernel-a.efi" A --scenario revoke-uefi-2011
scenario revoke-windows-pca-2011 "$W/stores/2023.fd" "$W/kernel-a.efi" A --scenario revoke-windows-pca-2011
scenario add-duplicate "$W/stores/2023.fd" "$W/kernel-a.efi" A --update "$W/add-duplicate-db.auth" --var db
scenario revoke-a-dual "$W/stores/2023.fd" "$W/kernel-ab.efi" "A then B" --update "$W/revoke-a-dual-dbx.auth" --var dbx
scenario revoke-b-dual "$W/stores/2023.fd" "$W/kernel-ab.efi" "A then B" --update "$W/revoke-b-dual-dbx.auth" --var dbx
lab results "$W" vm/results.tsv

# --- 8. objective 4: bcic's verdict on each rollover state, from the VM boots above ------------------
mkdir -p "$W/states"
for run in add-2023-before add-2023-after revoke-windows-pca-2011-after revoke-uefi-2011-after; do
  if [ -d "$W/runs/$run/bundle" ]; then
    bin/bcic analyse "$W/runs/$run/bundle" --json -o "$W/states/$run.json" || true
  fi
done
lab states "$W" vm/states.tsv
