# Finding catalogue

Stable ids. Wording for each lives in `texts/en.yaml` (the owner edits it); the rule for severity lives in code and is described here. Add new ids here first.

## Secure Boot state

| Id | Severity rule | Evidence |
| --- | --- | --- |
| `SB.STATE` | green: on, user mode. amber: off. red: Setup Mode on (anyone can enrol keys) | `SecureBoot`, `SetupMode`, `AuditMode`, `DeployedMode` |
| `SB.PK.TEST` | red: PK subject or issuer contains a test marker from `knowledge/microsoft-certs.json` (PKfail) | PK certificate |
| `SB.PK.OWNER` | info: who owns the Platform Key | PK subject |
| `SB.VARS.MISSING` | red: Secure Boot on but PK, KEK or db missing or unreadable | file list |
| `SB.CERT.EXPIRED` | info: certificates past their end date; UEFI does not check expiry, but nothing new will be signed with them | dates |

## Rollover readiness (2026 certificate change)

| Id | Severity rule | Evidence |
| --- | --- | --- |
| `RO.KEK2023` | green: Microsoft Corporation KEK 2K CA 2023 in KEK. amber: missing (future db and dbx updates from Microsoft cannot be applied) | KEK fingerprints |
| `RO.DB.UEFICA2023` | green: Microsoft UEFI CA 2023 in db. amber: missing (Linux shims signed only with the 2023 CA will not boot) | db fingerprints |
| `RO.DB.UEFICA2011` | info: present or absent | db |
| `RO.DB.OPTIONROM2023` | info: Microsoft Option ROM UEFI CA 2023 present or absent (add-in cards with 2023-signed firmware) | db |
| `RO.DB.WINDOWS` | info: Windows PCA 2011 and Windows UEFI CA 2023 (matters only with Windows) | db |
| `RO.BOOT.APPROVER` | green: this boot was approved by a 2023 certificate or the owner's own key. amber: approved by UEFI CA 2011 only | PCR 7 authority events |
| `RO.SHIM.SIGNERS` | info: which CAs signed the shim on disk. amber: signed by 2011 only and no 2023-signed shim installed | PE certificate table |
| `RO.SBAT` | info: SBAT level and date | `SbatLevelRT` |
| `RO.DBX` | info: number of revoked hashes and certificates. amber: fwupd reports a pending dbx update | dbx, `fwupd/` |
| `RO.NVRAM` | info: firmware variable store usage. amber: under 10% free (updates may fail) | `efivars/space.txt` |

## Measured boot

| Id | Severity rule | Evidence |
| --- | --- | --- |
| `MB.LOG` | info: log format, banks, event count. red: no log or unreadable | event log |
| `MB.REPLAY` | green: PCRs 0-7 replay in every bank. red: any of 0-7 differ. info: 8-15 extended after boot, not checked | per-PCR table |
| `MB.SEPARATOR` | red: a separator in PCRs 0-7 holds the error value instead of zeros | events |
| `MB.QUIRK` | info: firmware deviates from the spec in a harmless way (for example, variable digests over the data only) | events |
| `MB.UNKNOWN` | info: event types we do not decode | events |

## Witnesses

| Id | Severity rule |
| --- | --- |
| `W1.SECUREBOOT` | green: all agree. red: the measured value or kernel disagrees with the variable |
| `W2.POLICY` | green: PK, KEK, db, dbx unchanged since boot. amber: changed since boot (the next boot's PCR 7 will differ) |
| `W3.LOG` | same verdict as `MB.REPLAY`, shown as a witness pair |
| `W4.ESP` | green: every PCR 4 program found on disk with the same hash. amber: changed since boot. info: not found on the ESP |
| `W5.MOK` | green: agree. amber: changed since boot |
| `W6.SBAT` | green: agree. amber: changed since boot |
| `W8.FWUPD` | info: where fwupd's HSI result and ours differ, with both values |

## Disk encryption

| Id | Severity rule |
| --- | --- |
| `LUKS.TPM` | info: which LUKS volumes unlock with the TPM and which PCRs they depend on |
| `PF.BITLOCKER` | info: a BitLocker volume on this machine (Windows dual boot); preflight asks for its recovery key before an update |
| `PF.WINDOWS` | info: Windows Boot Manager in the boot entries, no BitLocker volume seen |
| `LUKS.AT.RISK` | amber: a TPM-unlocked volume depends on PCR 7 and W2 says the policy changed since boot, or fwupd has a pending KEK, db or dbx update: the next boot will ask for the recovery key once |

## Crypto-agility (H6)

| Id | Severity rule |
| --- | --- |
| `CA.BANKS` | info: active PCR banks. amber: SHA-1 only |
| `CA.KEYS` | info: algorithm and size of every PK, KEK and db key, with NIST transition dates |
| `CA.TPM.ALGS` | info: what the TPM supports, what post-quantum boot would need |

## History and prediction

| Id | Severity rule |
| --- | --- |
| `H2.DRIFT` | info: what changed since the previous boot, explained per PCR |
| `H2.CHAIN` | green: history chain verifies. red: broken (a record was edited, removed or reordered) |
| `H1.PCR7` | info: predicted PCR 7 after the update, per bank |
| `H1.BOOT` | green: every boot program still approved (programs built into the firmware always run). red: something would no longer boot. info: some programs could not be checked (`partial`), none could (`unknown`), or Secure Boot is off so nothing is checked (`sboff`) |
| `H1.LUKS` | amber: TPM-unlocked volumes that will need the recovery key once |

## Collection

| Id | Severity rule |
| --- | --- |
| `COL.MISSING` | info: a source that could not be read, and why (from `errors.txt`) |
| `COL.NOEFI` | red: not booted in UEFI mode; most checks cannot run |
| `COL.BUNDLE` | red: the input is not a readable bcic bundle v1 (no or invalid `manifest.json`, wrong format or version, unreadable archive); analysis stops, exit 3. amber: parts were skipped as unsafe (links, devices, paths outside the bundle, over the size caps) |
| `AT.QUOTE` | green: the TPM quote's signature verifies, it carries the verifier's nonce and selects PCRs 0-7. red: any of these fails |
| `AT.REPLAY` | green: the bundle's event log replays to the PCR digest the TPM signed. red: it does not |
| `AT.KEY` | info: the attestation key is not chained to the TPM maker's endorsement certificate (the limit of H3-lite) |
| `KN.PACK` | green: the knowledge pack's Ed25519 signature and every file hash verify. red: they do not, so certificate facts may have been changed |
| `COL.READONLY` | green: the collector saw the firmware-variable store mounted read-only (`system/efivars-mount.txt` starts with `ro`): the operating system, not only bcic's code, kept the capture read-only. info: it saw it writable (collected without the sandbox). No finding when the bundle does not record it (quick-capture bundles) |
| `COL.CHECKSUM` | amber: files changed, went missing or were added after capture (`SHA256SUMS` disagrees), or `SHA256SUMS` is absent; results built on those files may not reflect the machine |
