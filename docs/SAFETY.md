# Safety rules (hard rules, no exceptions)

bcic only reads. These rules apply to every script in this repository, to anyone working on it, and to both laptops. Virtual machines under `vm/` are the only place where writes are allowed.

## Never run on a real machine

- Anything that writes to `/sys/firmware/efi/efivars/`: copying, `dd`, `tee` or `echo` into it, `chattr -i` on it, `efivar -w`, `efi-updatevar`, `efibootmgr` with any flag that creates, deletes or reorders entries.
- `fwupdmgr update`, `install`, `reinstall`, `downgrade`, `activate`, `switch-branch`, and any `fwupdtool` command. (`fwupdmgr security --json`, `get-devices` and `get-updates` only read and are allowed.)
- `mokutil --import`, `--delete`, `--reset`, `--revoke-import`, `--revoke-delete`, `--disable-validation`, `--enable-validation`, `--set-sbat-policy`. (`--sb-state`, `--pk`, `--kek`, `--db`, `--dbx`, `--list-enrolled` only read.)
- `sbctl enroll-keys`, `reset`, `create-keys`, `sign`, `sign-all`, `rotate-keys`.
- TPM changes: `tpm2_clear`, `tpm2_changeauth`, `tpm2_nvdefine`, `tpm2_nvwrite`, `tpm2_nvundefine`, `tpm2_evictcontrol`, `tpm2_pcrextend`, `tpm2_pcrreset`, `tpm2_dictionarylockout`.
- Disk-encryption changes: any `systemd-cryptenroll` enrolment or wipe, `cryptsetup luksAddKey`, `luksKillSlot`, `luksRemoveKey`, `token import` or `token remove`.
- Any change in the firmware settings screen, including "reset to default keys".

## Allowed sources (read-only)

`/sys/firmware/efi/efivars/*` reads, `/sys/kernel/security/tpm0/binary_bios_measurements`, `/sys/class/tpm/tpm0/pcr-*/N`, `tpm2_pcrread`, `tpm2_getcap`, `tpm2_eventlog`, the read-only `mokutil` flags above, `efibootmgr -v` (owner or collector only), `bootctl status`, `cryptsetup luksDump`, `lsblk`, `/sys/class/dmi/id/*` except serial numbers and UUIDs, `fwupdmgr security --json`.

## Before testing on the teammate's laptop

Check whether its disk unlocks with the TPM: `lsblk -f`, then `sudo systemd-cryptenroll /dev/<partition>` (with only a device argument it lists the unlock methods and changes nothing). If there is a `tpm2` row, keep the passphrase or recovery key at hand anyway. bcic never changes PCR 7, but a tired person at 3 a.m. might run something else.

## Privacy

Bundles never contain serial numbers, system UUIDs, TPM endorsement certificates, MAC addresses or hostnames. `--redact` additionally removes partition GUIDs, LUKS UUIDs and the kernel command line. Reports shown in the app come from redacted data.

## Threat model: what bcic cannot do (say this in the viva before anyone asks)

1. bcic runs on the machine it checks. Malware with kernel access can feed it false data. Only verifying somewhere else closes that gap: remote attestation with a TPM quote (H3, designed) or a separate read-only system booted from USB.
2. bcic sees only what firmware exposes through Linux. It does not read the firmware image in the flash chip.
3. An event log that replays to the TPM's values proves the log is genuine, not that what it records is good. That judgement comes from rules and known-good references, which can be out of date.
4. Behaviour of real firmware differs between makers. Every claim about firmware behaviour is labelled with the machines it was tested on.
