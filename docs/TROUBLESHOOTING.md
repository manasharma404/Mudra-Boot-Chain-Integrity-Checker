# Troubleshooting

Each entry: what you see, why, what to do. Every case here was met while building and testing bcic.

## Capturing

**`bcic capture` or `bcic check` says it needs root (exit 77).**
The firmware event log (`/sys/kernel/security/tpm0/binary_bios_measurements`) is readable only by root. Run `sudo bcic capture -o DIR`. Everything else works without root.

**"systemd-run not available; collecting without the read-only sandbox".**
The machine has no running systemd (a container, a live system without it). The capture still works; the report's `COL.READONLY` finding then shows that the firmware variables were not mounted read-only during the capture.

**`COL.READONLY` says the variables were writable (`rw`).**
On some systemd versions `ProtectKernelTunables=yes` alone leaves efivarfs writable; bcic always adds `ProtectSystem=strict`, `PrivateNetwork=yes` and `NoNewPrivileges=yes`, which made it read-only on every machine tested. To check yours:
`sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p PrivateNetwork=yes -p NoNewPrivileges=yes findmnt -no OPTIONS /sys/firmware/efi/efivars` must start with `ro`.

**`COL.MISSING` findings, or "N sources could not be read (see errors.txt)".**
A tool or file was not there: `tpm2-tools`, `mokutil`, `cryptsetup` or `fwupd` not installed, no TPM, or a container. The bundle's `errors.txt` names each source and why. Install the optional packages for a fuller capture.

**`COL.NOEFI`: the machine booted in legacy BIOS mode.**
Secure Boot and the UEFI event log need UEFI. Nothing to fix in bcic; the report says what could be checked.

## Reading the report

**`COL.CHECKSUM`: a file in the bundle does not match `SHA256SUMS`.**
The bundle was changed or damaged after capture (a copy that failed, an edit). Capture again; do not trust the report for that file.

**`MB.REPLAY` is red: the event log does not replay to the TPM.**
For PCRs 0 to 7 this is serious: the log is incomplete or was changed. For PCRs 8 to 15 bcic marks values "extended after boot, not checked" when something other than the firmware extended them (systemd, IMA); that is normal.

**`W4.ESP` is amber right after a kernel or boot-loader update.**
The file on disk is newer than the one that started this boot. Expected until the next restart; the evidence says whether the firmware would accept the new file. If you did not update anything, find out what changed the file.

**`W2.POLICY` or `LUKS.AT.RISK`: the Secure Boot keys changed since start-up.**
Something updated db, dbx or KEK (fwupd, a firmware menu). A disk that unlocks with the TPM using PCR 7 will ask for its recovery key at the next start; have it ready, then re-enrol with `systemd-cryptenroll`.

**`RO.KEK2023` or `RO.DB.UEFICA2023` is amber.**
The machine lacks Microsoft's 2023 certificates. It starts today; future boot loaders signed only with the 2023 certificate will not. `fwupdmgr get-updates` shows whether your maker ships the update. Run `bcic preflight` before installing it.

## Predicting and preflight

**`H1.BOOT` says "Could not check every boot program".**
Some programs that started this boot are not in the bundle (they were loaded from memory, or the capture skipped the ESP). bcic does not guess about them. Capture again with the ESP mounted.

**`H1.BOOT` says the update cannot block start-up.**
Secure Boot is off: the firmware checks nothing, so no Secure Boot update can stop it starting.

**`bcic predict --update FILE` says the file is not a signature list.**
The file is neither an `EFI_SIGNATURE_LIST` nor a signed update wrapping one (`EFI_VARIABLE_AUTHENTICATION_2`). Check you gave the update file itself and the right `--var`.

## Attestation

**`bcic attest verify` says the nonce does not match.**
The quote was made for a different challenge (an old one, or another machine's). Run `bcic attest challenge` again and use the new file for `quote`.

**It says the bundle has no event log, so nothing ties the quote to the report.**
The capture could not read `/sys/kernel/security/tpm0/binary_bios_measurements` (not root, no TPM, a container). The signature may be fine, but it proves nothing about this report. Run `sudo bcic attest quote` again on the machine itself.

**It says the event log does not replay to the quoted PCRs.**
The log sent with the quote is not the log of the start that was quoted, or it was changed. This is the case attestation exists to catch.

## The app and notifications

**`bcic app` says it needs pywebview (exit 69).**
Install `python-pywebview` (Arch) or `python3-webview` (Debian, Ubuntu). Meanwhile `bcic report BUNDLE -o report.html` gives the same interface in a browser.

**`bcic notify` shows nothing.**
There is no report yet (the boot service writes one after each start: `sudo systemctl enable bcic-collect.service`), or `notify-send` is missing (`libnotify`). Run `bcic notify` in a terminal: it says which.

**The report page opens black, or without the glow.**
Reload. If it persists, open it with `?report-only` at the end of the address to see the report without the animated header.

**No start-up sound.**
Only the app window plays it, and only if the system allows audio without a click; a report file in a browser is always silent.

## Tests

**A test is skipped "needs a systemd EFI binary" or "needs sbsign".**
Install `systemd-boot` (or `systemd-boot-efi` on Ubuntu) and `sbsigntools`. The Authenticode tests use them as an independent check.
