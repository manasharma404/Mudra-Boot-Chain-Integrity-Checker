# Mudra: Boot Chain Integrity Checker

This project checks how a Linux computer started, says whether that start can be trusted, and explains the answer twice: in plain words for anyone, and in full detail for experts. It also predicts what a Secure Boot update will do before you install it, and keeps a tamper-evident record of every start. Its desktop interface is called **Mudra**.

bcic only reads. It never changes firmware settings, the TPM or disk encryption.

New to Secure Boot, or to this code? [docs/EXPLAINER.md](docs/EXPLAINER.md) tells the whole story, from why Secure Boot exists to which file does what, with viva questions and answers.

## Why now

Secure Boot decides which programs a PC may start, using certificates stored in the firmware. Microsoft's 2011 certificates, which almost every PC relies on, are reaching the end of their life:

| Certificate | Job | Expires | Replaced by |
| --- | --- | --- | --- |
| Microsoft Corporation KEK CA 2011 | Signs updates to the allowed and revoked lists (db, dbx) | 24 June 2026 | KEK 2K CA 2023 |
| Microsoft Corporation UEFI CA 2011 | Approves Linux shims, drivers and add-in card firmware | 27 June 2026 | UEFI CA 2023, Option ROM UEFI CA 2023 |
| Microsoft Windows Production PCA 2011 | Approves Windows boot managers | 19 October 2026 | Windows UEFI CA 2023 |

Firmware does not check expiry dates, so nothing breaks on the day. What changes is that new boot loaders are signed only with the 2023 certificates, and updates can only arrive through the 2023 key. A machine without them will one day refuse a new Linux boot loader. And every update to these lists changes a TPM measurement (PCR 7), so a disk that unlocks itself with the TPM asks for its recovery key once. bcic tells you where a machine stands and what an update will do, before it does it.

## What it does

- **A verdict in plain words.** Green, amber (works today, needs attention) or red (something is wrong now), with the steps to fix each problem.
- **Two witnesses for every claim.** Existing tools each read one source. bcic asks at least two independent sources and reports when they disagree: the firmware variables as they are now, the TPM-anchored record of what the firmware measured at start-up, the kernel's own log, and the files on disk.

  | Witness | Fact | Sources compared |
  | --- | --- | --- |
  | W1 | Secure Boot was on | variable now, value measured at start-up, kernel log |
  | W2 | the key lists are the ones that started the machine | variables now, bytes measured into PCR 7 |
  | W3 | the boot record is genuine | replay of the event log, PCR values read from the TPM |
  | W4 | the boot programs on disk are the ones that ran | our own Authenticode hash of each file, the digest in PCR 4 |
  | W5, W6 | Machine Owner Keys and the SBAT level are unchanged | variables now, measured values |
  | W8 | overall posture | bcic's findings, fwupd's security attributes |

- **Every measurement, listed.** The expert view lists each event the firmware recorded in PCRs 0 to 7, in order: firmware code, Secure Boot variables, boot programs, the certificate that approved each one. `tools/bash-eventlog.sh` does the same in pure Bash, and a test checks it agrees with the Python parser event by event.
- **Rollover readiness.** Which of Microsoft's 2011 and 2023 certificates are present, which certificate approved this start, how current the revocation list (dbx) and SBAT level are.
- **What-if predictor.** `bcic predict` applies an update to a copy of this machine's records the way EDK2 firmware does. It then tells you three things: the new PCR 7, whether every boot program would still be accepted, and whether a TPM-unlocked disk will ask for its recovery key.
- **History and drift.** Every start is recorded in a hash chain: editing, deleting or reordering a record breaks it. `bcic history diff` explains what changed between two starts (firmware update, new kernel, changed boot menu, updated key lists).
- **Crypto-agility.** The key types, sizes and hash algorithms in use, the TPM's supported algorithms and PCR banks, and what NIST IR 8547 means for them (RSA and ECC deprecated after 2030, disallowed after 2035).
- **Proof from a second machine.** `bcic attest` has the checked machine's TPM sign PCRs 0 to 7 together with a fresh challenge from the checking machine, which then verifies the signature and that the event log replays to exactly what the TPM signed (witness W9). Malware on the checked machine can no longer simply invent a clean report.
- **Preflight.** `bcic preflight` lists what to check and have ready before a Secure Boot or firmware update: room in the firmware's variable store, disks that unlock with the TPM, Windows with BitLocker on the same machine, the recovery keys.
- **Get help.** `bcic analyse --markdown` writes a redacted summary to paste into a forum post or bug report (Mudra has a button for it).
- **Mudra, report, notification, fleet.** A desktop window, a single-file HTML report, a notification at login, a boot service that records every start, and a table across many machines.

## It only reads

- The only code that runs as root is the collector (`lib/collect/collect.sh`, Bash, under 300 lines). It copies evidence into a folder called a bundle, and everything else works on that bundle, unprivileged and offline.
- The collector runs inside a systemd sandbox that mounts the firmware variables read-only. The capture records that mount, and the report shows it as the finding `COL.READONLY`: the read-only promise is checked by the operating system, not just stated.
- Bundles never contain serial numbers, system UUIDs, TPM endorsement certificates, MAC addresses or hostnames. `--redact` also drops partition GUIDs, LUKS UUIDs and the kernel command line.
- Every file it reads (event logs, firmware variables, boot programs) is treated as untrusted: every length and offset is bounds-checked, and anything unreadable becomes a finding instead of a crash.

What bcic cannot do:

1. It runs on the machine it checks. Malware with kernel access could feed it false data. `bcic attest` closes most of that gap by having the TPM sign what it measured, checked on a second machine; the signing key is not yet chained to the TPM maker's certificate, so a fully faked TPM is not ruled out.
2. It sees only what the firmware exposes through Linux, not the firmware image in the flash chip.
3. A log that matches the TPM proves the log is genuine, not that what it records is good. That judgement comes from rules and known-good references, which can be out of date.
4. Firmware from different makers behaves differently. Every claim about firmware behaviour says which machines it was tested on.

More in [docs/SAFETY.md](docs/SAFETY.md).

## Install

From this repository, on Arch Linux:

```
cd packaging/arch && makepkg -si
```

On Debian or Ubuntu: `bash packaging/deb/build.sh`, then `sudo apt install ./packaging/deb/bcic_1.0.0_all.deb`. On Fedora: `bash packaging/rpm/build.sh`, then `sudo dnf install ./packaging/rpm/bcic-1.0.0-1.*.noarch.rpm`. All three install the same files (`packaging/install.sh`) and were each installed, used and removed in a clean container.

This installs `bcic` to `/usr/bin`, the boot service, the login notification and the manual (`man bcic`); `docs/TROUBLESHOOTING.md` covers what can go wrong. Optional packages add features: `python-pywebview` (the Mudra window), `libnotify` (notifications), `tpm2-tools`, `mokutil`, `cryptsetup` and `fwupd` (more evidence in each capture).

To run from a checkout instead, install `python python-cryptography python-yaml` and use `bin/bcic`.

## Use

```
sudo bcic check                                   # check this machine now
sudo bcic capture -o ~/boot-evidence              # save the evidence as a bundle
bcic analyse ~/boot-evidence --plain              # or --expert, or --json
bcic report ~/boot-evidence -o report.html        # one self-contained page to share
bcic app                                          # the Mudra window on the latest report
bcic predict ~/boot-evidence --scenario add-2023  # what would the 2023 certificates change?
bcic predict ~/boot-evidence --update DBUpdate.bin --var db
bcic history list | verify | diff A B             # the record of every start
bcic fleet reports/*.json                         # one row per machine
bcic attest challenge                             # on the checking machine: a fresh nonce
sudo bcic attest quote --nonce HEX -o quote       # on the checked machine: the TPM signs PCRs 0-7
bcic attest verify quote --nonce nonce.txt        # on the checking machine: signature, nonce, replay
```

Scenarios for `predict`: `add-2023`, `revoke-uefi-2011`, `revoke-windows-pca-2011`. `--update` takes a signed update file or a bare signature list.

To record every start automatically:

```
sudo systemctl enable bcic-collect.service
```

Each start then gets a redacted bundle in `/var/lib/bcic/boots/`, a report in `/var/lib/bcic/reports/` and a record in the history chain; at login, `bcic notify` shows the verdict.

Exit codes: 0 green, 1 amber, 2 red, 3 could not analyse, 64 bad command line, 69 a program bcic needs is missing (for example pywebview for the window), 77 needs root. `--json` output follows [schema/report.schema.json](schema/report.schema.json).

## What was verified, and where

**On a real laptop** (Dell Inspiron 13 5310, Arch Linux, Secure Boot on with the owner's own keys alongside Microsoft's):

- the replay of the event log equals the TPM's PCRs 0 to 15;
- every certificate and signature list matches what `openssl` reads;
- bcic's Authenticode hash of each boot program equals the digest the firmware logged in PCR 4;
- three captured starts agree, and the history chain verifies;
- the sandbox kept the firmware variables read-only during capture;
- the predictor reproduces the certificate that approved the start, and with no update its PCR 7 equals the TPM's.

**In virtual machines on real firmware** (OVMF, Secure Boot on, a software TPM). Each update was applied inside the VM as a signed write, the way real updates arrive, and the VM was started again: [vm/results.tsv](vm/results.tsv) compares bcic's prediction with what the TPM recorded. [vm/states.tsv](vm/states.tsv) shows bcic's verdict on each rollover state. How to repeat it: [docs/TESTING.md](docs/TESTING.md).

Run on 1 December 2026 with edk2-ovmf 202608:

| Update applied inside the VM | PCR 7 predicted = PCR 7 recorded | Start-up predicted = what happened |
| --- | --- | --- |
| KEK += Microsoft KEK 2023, db += the three 2023 CAs (`add-2023`) | yes, in all four PCR banks | yes: starts |
| dbx += UEFI CA 2011 (`revoke-uefi-2011`) | yes | yes: starts |
| dbx += Windows PCA 2011, the BlackLotus fix (`revoke-windows-pca-2011`) | yes | yes: starts |
| db += a certificate already there: the firmware drops it | yes: unchanged | yes: starts |
| An image signed twice (lab CA A, then B); dbx += A | no PCR 7: it does not start | yes: refused |
| The same image; dbx += B | no PCR 7: it does not start | yes: refused |

The last two rows answer a real rollover question: a boot loader signed with both the old and the new certificate is refused once either one is revoked. Every prediction was right.

| Rollover state (objective 4) | bcic's verdict |
| --- | --- |
| 2011 certificates only | amber: KEK 2023 and UEFI CA 2023 missing |
| 2023 certificates added | green |
| ... and Windows PCA 2011 revoked | green; names Windows PCA 2011 as revoked |
| ... and UEFI CA 2011 revoked | green; names UEFI CA 2011 as revoked |

The lab signs its boot image with its own keys, standing in for Microsoft's (only Microsoft can sign with those); Microsoft's real certificates sit in the key lists as each scenario says.

**Tests.** Parsers are written from the specifications and cross-checked against `tpm2_eventlog`, `openssl` and `sbsign`. Every parser is fuzzed with malformed input. The suite runs on Ubuntu and Arch on every push.

## How it works

```
collector (Bash, root, read-only, sandboxed)  ->  bundle (plain files + SHA256SUMS)
analyser (Python, unprivileged, offline)      ->  parsers -> model -> checks and witnesses -> findings
views                                         ->  plain | expert | JSON | HTML report | Mudra | notification
```

Every check returns findings (id, severity, plain text, expert facts, fix steps, evidence). The wording lives in [texts/en.yaml](texts/en.yaml), separate from the code. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); every finding: [docs/FINDINGS.md](docs/FINDINGS.md).

## Repository

| Path | What it is |
| --- | --- |
| `bin/bcic` | the command |
| `lib/collect/collect.sh` | the collector, the only code that runs as root |
| `lib/bcic/` | parsers, model, checks, witnesses, predictor, history, views |
| `ui/` | Mudra, the interface (also used for the HTML report) |
| `texts/en.yaml` | every sentence a user reads, by finding id |
| `knowledge/` | Microsoft's Secure Boot certificates and the facts bcic uses about them |
| `schema/` | the JSON report format and two sample reports |
| `fixtures/` | real TPM event logs (from the tpm2-tools test suite) and signature lists |
| `tests/` | pytest and bats |
| `vm/` | the lab: OVMF variable stores, the ground-truth runs and their results |
| `packaging/` | Arch package, boot service, login notification |
| `docs/` | the explainer, specification, architecture, safety rules, findings, testing |

Run the tests with `python3 -m pytest -q` and `bats tests/`.

## Project

Final-semester capstone project for CSET-213, Bennett University, 2026, built by Mana Sharma and Gaurang Goel.

Copyright 2026 Mana Sharma and Gaurang Goel, all rights reserved (see `COPYING`). The event logs in `fixtures/eventlog/` come from the tpm2-tools test suite under its BSD licence (`fixtures/eventlog/LICENSE-tpm2-tools`).
