# Testing

Three sources of truth, in order of strength: the firmware itself (its PCR values and PCR 4 digests), the specifications, and existing tools (`tpm2_eventlog`, `openssl`, `mokutil`). Our parsers decide; the others check us.

## Fixtures

Event logs from the tpm2-tools test suite (BSD 3-clause, licence in `fixtures/eventlog/LICENSE-tpm2-tools`). Each has a golden decode made by `tpm2_eventlog`, ending with a `pcrs:` replay table.

| File | Format and banks | Secure Boot | Exercises |
| --- | --- | --- | --- |
| `event-arch-linux.bin` | crypto-agile, SHA-1 + SHA-256 | off | baseline parse and replay, PCRs 0-8 |
| `event-bootorder.bin` | crypto-agile, SHA-1 + SHA-256 | off | boot variables in PCR 1 (drift rules), 104 events |
| `event-gce-ubuntu-2104-log.bin` | crypto-agile, SHA-1 + SHA-256 + SHA-384 | off | three banks; shim present (SbatLevel authority, PCR 14) |
| `event-moklisttrusted.bin` | crypto-agile, SHA-256 only | **on** | authority events `db`, `SbatLevel`, `MokListTrusted`, `Shim`: approver, W5, W6 |
| `event-postcode.bin` | crypto-agile, SHA-1 + SHA-256 | **on** | `EV_POST_CODE`, authority `db` and `Shim` |
| `event-sd-boot-fedora37.bin` | crypto-agile, SHA-256 | off | systemd-boot, PCR 12 from systemd-stub, no PCR 4 application events |
| `event-uefi-sha1-log.bin` | legacy SHA-1 only | off | the old format |

Notes:
- Golden files come from different `tpm2_eventlog` versions and decode some fields differently (`SecureBoot` appears as `00` in one and `Enabled: No` in another). Compare PCR indexes, event types and digests, not decoded text.
- The lab prototypes need variable data as hex: decode the `.bin` with your own `tpm2_eventlog` (5.6 prints hex) instead of using the golden files.
- `event-uefi-sha1-log.bin.yaml` repeats keys under one mapping instead of a list; a YAML loader keeps only the last event. Read it line by line.

Signature-list fixtures (built from Microsoft's real certificates):

| File | Bytes | Content |
| --- | --- | --- |
| `fixtures/esl/db-efivar.bin` | 3,096 | efivarfs format: attribute `0x27`, then UEFI CA 2011 and UEFI CA 2023, one list each, owner Microsoft |
| `fixtures/esl/mixed.bin` | 3,172 | the same plus one SHA-256 list (owner `605dab50-...`, shim) |
| `fixtures/esl/a.esl` | 1,600 | one list: UEFI CA 2011 |
| `fixtures/esl/b.esl` | 1,492 | one list: UEFI CA 2023 |
| `fixtures/esl/h.esl` | 76 | one SHA-256 entry holding a zero hash (a placeholder, not a real revocation) |

Size facts for tests: a db holding the two 2011 certificates is 3,143 bytes of data; with all five Microsoft db certificates it is 7,636 (measured in the lab VMs).

## The teammate's routine

Step-by-step version for the teammate, with install lines per distribution: `docs/TEAMMATE.md`.

Once:
1. `sudo pacman -S --needed tpm2-tools mokutil efitools sbsigntools openssl python python-cryptography python-yaml` (or the equivalent on their distribution; tell the owner which one).
2. Check disk unlocking with a read-only command: `sudo cryptsetup luksDump /dev/<luks partition> | sed -n '/^Tokens:/,/^Digests:/p'`. If there is a `systemd-tpm2` token, find the recovery key or passphrase before anything else. (We avoid `systemd-cryptenroll` here: it only lists with a bare device, but one extra flag enrols or wipes.)

Every capture:
3. `sudo bash tools/quick-capture.sh` and send the `.tar.gz` it names. It is read-only and leaves out serial numbers, UUIDs, EK certificates and network identities. Add `--redact` to also drop partition GUIDs and the kernel command line.

Every build:
4. `git pull`, then `bin/bcic analyse <capture> --plain` and `--expert`.
5. Compare with the tools: `mokutil --sb-state`, `bash prototypes/readiness.sh`, `sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements | tail -40`, `sudo tpm2_pcrread sha256`.
6. Anything wrong, surprising or unclear: a bug report.

From B2 on, capture with bcic itself: `sudo bin/bcic capture -o /tmp/b && bin/bcic analyse /tmp/b`.

## Bug template

```
Build:     <git rev-parse --short HEAD>
Machine:   <vendor model>, <distribution>, <uname -r>
Capture:   captures/<name>
Command:   <exact command>
Expected:  <what, and which tool or document says so>
Actual:    <what happened>
Output:    <paste>
```

## Checks only a person can run

| Check | Command | Expected |
| --- | --- | --- |
| Collector sandbox makes efivarfs read-only | `sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p PrivateNetwork=yes -p NoNewPrivileges=yes findmnt -no OPTIONS /sys/firmware/efi/efivars` (bcic's own properties; `ProtectKernelTunables` alone gave `rw` on the teammate's Arch laptop) | starts with `ro`; the capture's `system/efivars-mount.txt` must agree |
| Collector runs end to end | `sudo bin/bcic capture -o /tmp/b` | bundle written, `errors.txt` explains every gap |
| Units are valid | `systemd-analyze verify packaging/systemd/bcic-collect.service` | no errors |

## VM states (objective 4 and H1 ground truth)

`vm/make-states.sh` builds firmware variable stores from Microsoft's real certificates; `vm/run-vm.sh STATE ISO` boots one with a fresh software TPM. Use a live ISO that ships shim (Fedora or Ubuntu; Arch's ISO has no shim).

| State | KEK | db | dbx | Expected bcic result |
| --- | --- | --- | --- | --- |
| `vars-2011.fd` | lab owner, MS KEK 2011 | Windows PCA 2011, UEFI CA 2011 | empty | amber: `RO.KEK2023` and `RO.DB.UEFICA2023` missing |
| `vars-2023.fd` | + MS KEK 2023 | + Windows UEFI CA 2023, UEFI CA 2023, Option ROM CA 2023 | empty | readiness green |
| `vars-revoked.fd` | as 2023 | as 2023 | Windows PCA 2011 | green for Linux; `RO.DB.WINDOWS` notes the revocation |
| `vars-revoke-uefi2011.fd` | as 2023 | as 2023 | UEFI CA 2011 | the H1 experiment: does a dual-signed shim still boot? |

Boot each state, capture inside the VM with the quick-capture script, and copy the tarball out to `captures/vm-<state>.tar.gz`.

## Demo checklist

- Captures from both laptops and every VM state are in `captures/`.
- An exported HTML report for each, as a fallback if the app fails.
- The backup demo video.
- Nothing needs the network.
- The teammate's recovery key is at hand.
