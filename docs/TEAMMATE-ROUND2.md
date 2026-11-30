# bcic: teammate round 2

Great results last time: bcic's values matched `tpm2_pcrread` exactly. This round checks the new
build on your laptop and records one restart. About 15 minutes plus one restart. Everything here
only reads; nothing changes your firmware, TPM or disk.

## 1. Update and compare readiness

```bash
cd ~/bcic && git pull
bash prototypes/readiness.sh
```

## 2. Capture with bcic itself, inside its read-only sandbox

```bash
sudo bin/bcic capture -o ~/bcic-b2
bin/bcic analyse ~/bcic-b2 --expert
cat ~/bcic-b2/system/efivars-mount.txt
```

## 3. Prove the sandbox makes firmware variables read-only

The first word of the output should be `ro`.

```bash
sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes findmnt -no OPTIONS /sys/firmware/efi/efivars
```

## 4. Restart the laptop once, then capture again

This feeds the "what changed between boots" feature.

```bash
sudo bin/bcic capture -o ~/bcic-after-reboot
bin/bcic analyse ~/bcic-after-reboot --plain
```

## Send back

1. The text output of steps 1, 2 (all three commands), 3 and 4 (screenshots are fine).
2. Both folders in one file:

   ```bash
   tar -czf ~/bcic-round2.tar.gz -C ~ bcic-b2 bcic-after-reboot
   ```

   Send `~/bcic-round2.tar.gz` privately (direct message or email).

## As before

Don't edit any file in the repo, and don't change anything in the firmware settings. If any
command asks to change something, stop and message me.
