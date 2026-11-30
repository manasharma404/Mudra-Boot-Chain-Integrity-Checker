#!/bin/busybox sh
# shellcheck shell=sh
# /init of the bcic lab VM. vm/ground-truth.sh builds it into the VM's initramfs; it never runs on
# the host. It captures what the firmware recorded at this boot as a bcic bundle (format v1) onto the
# scratch disk, applies the signed update named on the kernel command line (bcic.apply=NAME), and
# powers off.
#
# Applying an update writes firmware variables. SAFETY.md allows that only in virtual machines under
# vm/, so it refuses unless the hardware is QEMU's and the command line carries bcic.lab=1.
/bin/busybox --install -s /bin
export PATH=/bin
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t securityfs securityfs /sys/kernel/security
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
EFIVARS=/sys/firmware/efi/efivars

say() { echo "BCIC: $*"; }

LAB=0
APPLY=""
for w in $(cat /proc/cmdline); do
  case $w in
    bcic.lab=1) LAB=1 ;;
    bcic.apply=*) APPLY=${w#bcic.apply=} ;;
  esac
done

# --- capture: the event log, every PCR bank, the Secure Boot variables ----------------------------
B=/bundle
mkdir -p $B/eventlog $B/pcrs $B/efivars $B/system
cat /sys/kernel/security/tpm0/binary_bios_measurements > $B/eventlog/binary_bios_measurements
for d in /sys/class/tpm/tpm0/pcr-*; do
  [ -d "$d" ] || continue
  i=0
  while [ $i -le 23 ]; do
    printf '%d %s\n' $i "$(tr 'A-F' 'a-f' < "$d/$i")"
    i=$((i + 1))
  done > "$B/pcrs/${d##*/pcr-}.txt"
done
for f in "$EFIVARS"/*; do
  n=${f##*/}
  case $n in
    SecureBoot-*|SetupMode-*|AuditMode-*|DeployedMode-*|PK-*|KEK-*|db-*|dbx-*|dbt-*|dbr-*|BootCurrent-*|BootOrder-*)
      cat "$f" > "$B/efivars/$n" ;;
  esac
done
uname -srvm > $B/system/uname.txt
cat > $B/manifest.json <<EOF
{
  "format": "bcic-bundle",
  "version": 1,
  "created_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "tool": "bcic lab VM (vm/lab-init.sh)",
  "boot_id": "$(cat /proc/sys/kernel/random/boot_id)",
  "kernel": "$(uname -r)",
  "redacted": false,
  "efi": true,
  "tpm": true
}
EOF
tar -cf /dev/vda -C $B .
sync
say "captured"

# --- apply: each file is one efivarfs write (4-byte attributes, then the signed update) -------------
if [ -n "$APPLY" ]; then
  if [ "$LAB" != 1 ] || [ "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)" != QEMU ]; then
    say "refusing to write firmware variables: this is not the bcic lab VM"
  else
    for f in "/updates/$APPLY"/*; do
      var=${f##*/}
      var=${var#*_}
      chattr -i "$EFIVARS/$var" 2>/dev/null
      if dd if="$f" of="$EFIVARS/$var" bs=1M 2>/tmp/dd.err; then
        say "applied $var"
      else
        say "FAILED $var: $(tail -n 1 /tmp/dd.err)"
      fi
    done
  fi
fi
say "done"
sync
poweroff -f
