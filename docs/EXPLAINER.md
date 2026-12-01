# bcic and Mudra: the complete explainer

*Boot Chain Integrity Checker (bcic) and its desktop interface, Mudra. Built by Mana Sharma and Gaurang Goel for CSET-213 at Bennett University, evaluated on 2 December 2026.*

This document is for the two of us, and for anyone who wants to understand the project properly: what problem it solves, why that problem exists, how the code solves it, and where in the repository each part lives. It assumes no background in firmware or security. Every term is explained the first time it appears, and Part 5 collects them in a glossary.

How to read it:

- **Part 1, the story.** Why Secure Boot was invented, how it was broken, why 2026 is a turning point, and why a tool like bcic is needed. Read this first; everything else builds on it.
- **Part 2, what bcic achieves.** Goals, scope, who benefits, how it compares with existing tools (honestly, including where they are better), the minimum viable product and what is new.
- **Part 3, the technical execution.** One boot's journey through the code, step by step, with the file and function that does each step, so you can open it and read along.
- **Part 4, how we know it works.** Tests, real hardware, the virtual-machine lab.
- **Part 5, reference.** Glossary, a PCR cheat sheet, viva questions with answers, limits, and the numbers you can quote.

Links are relative to this file, so they work on GitHub and in an editor.

---

## Part 1. The story

### 1.1 How a computer starts

When you press the power button, the processor runs a small program stored in a chip on the motherboard: the **firmware**. Firmware wakes up the hardware (memory, disks, keyboard), then looks on the disk for a **boot loader**, a program whose only job is to load the operating system. The boot loader loads the **kernel** (the core of the operating system, here Linux), and the kernel starts everything else: services, the login screen, your desktop.

On a typical Linux laptop the chain looks like this:

```
firmware (UEFI)  ->  shim  ->  GRUB or systemd-boot  ->  Linux kernel  ->  systemd  ->  your desktop
```

Each link loads and then hands control to the next. This creates a simple but serious rule: **whoever controls an early link controls everything after it**, because later links only see what earlier links show them. Antivirus software, for example, starts long after the kernel. If something malicious ran before the kernel, the antivirus would be looking at a world that the malware had already arranged.

### 1.2 The problem: code that runs before the operating system

For decades PCs used **BIOS** firmware, which simply ran whatever code sat at the start of the disk (the master boot record). Nothing checked who wrote that code. Malware that replaced it, called a **bootkit**, ran before the operating system, could patch the kernel as it loaded, and could hide itself from every tool that started later. Reinstalling the operating system did not always help, because the infection lived below it.

The industry needed two things: a way to **refuse** code that is not trusted, and a way to **record** exactly what ran, so that someone can check afterwards. Secure Boot answers the first; measured boot answers the second. bcic works with both.

### 1.3 UEFI and Secure Boot: refusing untrusted code

**UEFI** (Unified Extensible Firmware Interface) is the modern replacement for BIOS. Version 2.3.1 of its specification (2011) added **Secure Boot**, and Microsoft's Windows 8 certification (2012) required PC makers to ship it switched on. Since then almost every PC has it.

The idea: every boot program is a signed file, and the firmware checks the signature before running it.

- Boot programs are **PE files** (Portable Executable, the same file format as Windows `.exe` files). A PE file can carry an **Authenticode signature**: a cryptographic signature over a special hash of the file, plus the certificates of whoever signed it.
- The firmware holds lists of trusted and forbidden certificates and hashes, stored as **UEFI variables** in a small writable flash memory (**NVRAM**).

There are four lists. A building's security desk is a useful picture:

| Variable | Role | In the picture |
| --- | --- | --- |
| **PK** (Platform Key) | The single owner key. Whoever holds it may change KEK. | The building's owner |
| **KEK** (Key Exchange Keys) | Keys allowed to change db and dbx. | The managers who may edit the guest lists |
| **db** (signature database) | Allowed: certificates and hashes of programs that may run. | The guest list |
| **dbx** (forbidden signature database) | Revoked: certificates and hashes that must never run. dbx always wins over db. | The banned list, checked first |

Updates to these lists must themselves be signed: a new db or dbx must be signed by a KEK key, a new KEK by the PK. That is why Microsoft's updates to dbx can be installed on millions of PCs: almost every PC has Microsoft's KEK certificate.

Secure Boot also has **modes**. In **Setup Mode** there is no PK, and anyone can write any key: Secure Boot offers no protection. In **User Mode** the PK is set and signatures are enforced. (Audit Mode and Deployed Mode are rarer variants.) bcic reports Setup Mode as red, because it silently turns the protection off.

On a normal PC: the PC maker (for example Dell) owns the PK. KEK holds the maker's key and Microsoft's KEK certificate. db holds Microsoft's two signing authorities: the **Windows Production PCA 2011**, which signs Windows boot managers, and the **Microsoft Corporation UEFI CA 2011**, which signs everything else ("third-party" code: Linux boot loaders, graphics-card firmware, network-card firmware).

Linux sees all of these variables as files under `/sys/firmware/efi/efivars/`, one file per variable, named `Name-GUID`. A **GUID** is a 128-bit identifier; here it says which "namespace" the variable belongs to (for example `8be4df61-...` for the global variables such as PK and KEK, `d719b2cb-...` for db and dbx). Each file starts with 4 bytes of **attributes** (who may read or write the variable), followed by the data. bcic reads these files; it never writes them.

### 1.4 How Linux fits in: shim, MOK and SBAT

Linux distributions do not want Microsoft to sign every kernel they build. The compromise is **shim**: a small first-stage boot loader that Microsoft signs once with the UEFI CA. Shim contains the distribution's own certificate, and it checks the next stage (GRUB, then the kernel) against that certificate. So the chain of trust runs: firmware trusts Microsoft's UEFI CA; Microsoft's CA signed shim; shim trusts the distribution; the distribution signed GRUB and the kernel.

Two shim features matter for bcic:

- **MOK** (Machine Owner Key): shim keeps its own list of extra keys that the machine's owner may add, by confirming at the keyboard during boot (so malware cannot add one silently). Linux sees the list as the variable `MokListRT`.
- **SBAT** (Secure Boot Advanced Targeting): a way to revoke old, vulnerable boot loaders by **generation number** instead of by hash. More on why in 1.6.

Some users skip Microsoft entirely and enrol **their own keys** with a tool such as `sbctl`: their own PK, KEK and db certificate, used to sign their own boot loader and kernel. Gaurang's laptop is set up like this; bcic recognises that the certificate that approved the boot ("Database Key") is the owner's own, and says so.

### 1.5 Measured boot and the TPM: recording what ran

Secure Boot says yes or no, then forgets. It keeps no record that anyone can check later. **Measured boot** adds the record.

A **TPM** (Trusted Platform Module) is a small security chip (or a protected part of the processor) in almost every PC made since about 2016. Among other things it holds **PCRs** (Platform Configuration Registers): a set of 24 registers, each one a hash value. A PCR cannot be written. It can only be **extended**:

```
new PCR value = Hash( old PCR value || measurement )
```

(`||` means "followed by".) The PCRs used during start-up begin at zero when the computer powers on. Before each stage of the boot runs the next one, it **measures** it (computes its hash) and extends a PCR with that hash. Because each new value depends on every value before it, the final PCR value is a fingerprint of the entire sequence: change one byte of one program, or the order of two programs, and the final value is completely different. Nothing can "un-extend" a PCR; only a reboot resets it.

The TPM only holds the final fingerprints. The details live in the **event log**: the firmware's diary of every measurement, kept in memory and shown by Linux at `/sys/kernel/security/tpm0/binary_bios_measurements`. Each **event** says which PCR was extended, what kind of thing was measured, the hash that was extended, and usually the thing itself (a variable's contents, a program's location on disk).

The event log itself is not protected: software that controls the kernel could change what it shows. But the TPM's PCR values cannot be forged by software. So there is a simple test: **replay** the log (start every PCR at zero and apply every logged extend, in order) and compare the result with what the TPM reports. If they match, the log is a true and complete record of this boot. If not, the log is incomplete or was tampered with. This replay is one of bcic's core checks.

Each PCR has a conventional job. The most important for bcic:

- **PCR 0**: the firmware's own code.
- **PCR 4**: every boot program that ran (shim, GRUB, the kernel...), by its Authenticode hash.
- **PCR 7**: the Secure Boot policy: whether Secure Boot was on, the exact contents of PK, KEK, db and dbx, and which certificate approved each boot program.

(The full table is in Part 5.)

Modern TPMs keep several **banks** of PCRs, one per hash algorithm (SHA-1, SHA-256, SHA-384...). A **crypto-agile** event log records a hash for every bank in every event.

What the TPM is used for:

- **Sealing**: the TPM can hold a secret, such as a disk-encryption key, and release it only if certain PCRs have the values they had when the secret was sealed. This is how a laptop can unlock its encrypted disk automatically at boot (**LUKS** with `systemd-cryptenroll` on Linux, **BitLocker** on Windows) and still refuse if someone tampers with the boot chain. The side effect: any legitimate change to a sealed PCR (for example, a db update changing PCR 7) also makes the TPM refuse, and the user is asked for the recovery key once.
- **Attestation**: the TPM can **quote**: sign its PCR values with a key that never leaves the chip, together with a fresh random number from whoever asked, so a second machine can check what booted. bcic does a light version of this (Part 3, step 11).

### 1.6 The cracks: why Secure Boot alone was not enough

Secure Boot only checks that a program was signed by someone trusted. It cannot know whether the signed program has a bug. Three incidents shaped the world bcic lives in:

**BootHole (2020).** Researchers at Eclypsium found a buffer overflow in how GRUB2 read its configuration file (CVE-2020-10713). An attacker able to edit that file could run their own code inside a perfectly signed GRUB, so Secure Boot happily approved it. Fixing it meant revoking every vulnerable signed GRUB and shim, across every distribution. Revoking by hash means one dbx entry per binary, and dbx lives in a small flash memory that was already filling up. The answer was **SBAT**: each boot component carries a generation number in a `.sbat` section, and one line in the `SbatLevelRT` variable ("grub,4") revokes every older generation at once. bcic reports the machine's SBAT level and checks it against what was measured at boot.

**BlackLotus (2023).** ESET documented the first publicly known UEFI bootkit able to bypass Secure Boot on fully updated Windows systems. It did not break any signature. It brought along an old Windows boot manager that had a known flaw (CVE-2022-21894) but was still validly signed and not yet revoked, and used that flaw to switch Secure Boot's protection off from inside. The lesson: as long as an old, vulnerable but signed program is trusted, an attacker can bring it with them. Microsoft's long-term fix (CVE-2023-24932, support article KB5025885) is to sign new boot managers with a new certificate (Windows UEFI CA 2023) and eventually put the old **Windows Production PCA 2011** into dbx, which revokes every boot manager it ever signed.

**PKfail (2024).** Binarly found that many devices from many makers shipped with **test** Platform Keys, certificates marked "DO NOT TRUST" or "DO NOT SHIP", whose private keys had leaked. Whoever has the PK's private key can rewrite KEK, db and dbx, and therefore sign anything. bcic checks the PK for those markers and reports a red finding (`SB.PK.TEST`) if it finds one.

The common thread: **what deserves trust changes over time**. Trust lists must be updated, and every update has side effects.

### 1.7 The 2026 rollover

Microsoft's 2011 certificates, the ones almost every PC trusts, reached the end of their validity in 2026 (dates from [`knowledge/microsoft-certs.json`](../knowledge/microsoft-certs.json), each identified by its exact SHA-256 fingerprint):

| Certificate (2011) | Job | Valid until | Replaced by (2023) |
| --- | --- | --- | --- |
| Microsoft Corporation KEK CA 2011 | Signs Microsoft's db and dbx updates | 24 June 2026 | Microsoft Corporation KEK 2K CA 2023 (to 2038) |
| Microsoft Corporation UEFI CA 2011 | Approves third-party code: Linux shims, drivers, option ROMs | 27 June 2026 | Microsoft UEFI CA 2023 and Microsoft Option ROM UEFI CA 2023 (to 2038) |
| Microsoft Windows Production PCA 2011 | Approves Windows boot managers | 19 October 2026 | Windows UEFI CA 2023 (to 2035) |

Firmware does not check expiry dates when it verifies a boot program, so nothing stopped working on those days. What changes is quieter, and therefore more dangerous:

1. **New boot loaders are signed only with the 2023 certificates.** A new shim signed only by the UEFI CA 2023 will be refused by a machine whose db lacks that certificate. The machine works today and fails after some future update or reinstall.
2. **Future db and dbx updates are signed with the 2023 KEK.** A machine without the KEK 2023 cannot accept them, so it stops receiving revocations (for example, the next BlackLotus-style fix).
3. **Every update to PK, KEK, db or dbx changes PCR 7.** A disk sealed to PCR 7 (LUKS with TPM unlocking, or BitLocker) will ask for its recovery key once after the update. Users who never wrote that key down can lose access to their data.
4. **Updates need free space in NVRAM**, and some firmware has bugs when applying them. A dual-boot machine shares one db between Linux and Windows.

So the questions a person needs answered are: Is my machine ready? Which certificate does it actually rely on? What will the next update do to it: will it still boot, and will my disk ask for its recovery key? No existing tool answers these in one place.

### 1.8 The gap bcic fills

Existing tools each answer one question from one source (Part 2.4 compares them). To answer "can I trust how my laptop started, and is it ready for the rollover?" today, an expert runs several tools, reads hexadecimal output, and does the reasoning in their head. An ordinary user cannot.

And there is a deeper problem: each tool **trusts its one source**. A tool that reads the `SecureBoot` variable trusts the variable. A tool that decodes the event log trusts the log. But sources can disagree: a variable can change after boot, a log can be edited, a file on disk can be replaced. **The disagreement is often the most important fact**, and no tool looks for it.

bcic's answer is to treat every security fact as a claim and to ask **at least two independent witnesses**: the firmware variable as it is now, the TPM-anchored record of what the firmware measured at boot, the kernel's own log, and the files on disk. Agreement is evidence. Disagreement is the finding.

---

## Part 2. What bcic achieves

### 2.1 In one paragraph

bcic is a Linux tool that verifies how this computer started, explains every result twice (in plain words for anyone, and with exact values for experts), reports readiness for the 2026 Secure Boot certificate rollover, predicts what a Secure Boot update will do before it is installed, keeps a tamper-evident history of every boot, and can prove its findings to a second machine using the TPM. It only ever reads. Its desktop interface is called **Mudra**.

### 2.2 Scope

**In scope:**

- Reading, never writing: firmware variables, the TPM event log, PCR values, TPM capabilities, the boot programs on the EFI system partition (the small disk partition, called the **ESP**, where boot loaders live), disk-encryption token metadata, fwupd's security report, and basic system facts.
- Analysing that evidence offline, from a saved copy (the **bundle**), so the analysis can be tested and shared without root access.
- Secure Boot state, the Platform Key, rollover readiness, the certificate that approved this boot, dbx and SBAT state, NVRAM space.
- Measured boot: parsing the event log, replaying it for every PCR bank, comparing with the TPM.
- Cross-checking witnesses W1 to W6, W8 and W9.
- Predicting a db, dbx or KEK update (H1), history and drift (H2), crypto-agility (H6), attestation between two machines (H3-lite), a fleet table, preflight checks, and a redacted summary for asking for help.
- Views: plain text, expert text, JSON, Markdown, a single-file HTML report, the Mudra desktop app, a login notification.

**Out of scope (on purpose):**

- **No writes** to firmware variables, the TPM or disk encryption, on any real machine. Writes happen only inside the virtual machines of the test lab (`vm/`).
- **No automatic fixes.** bcic gives steps; the user decides.
- **No network access** while running. Updates to bcic's knowledge come as a signed file (Part 3, step 12).
- **No Windows support** (it checks Linux machines; it does notice Windows and BitLocker on the same machine).
- **No reading of the flash chip.** bcic sees what the firmware exposes through Linux, not the firmware image itself.
- **The field study (H4)** was designed but not built in the time available; it would need ethics approval.

### 2.3 Who it is for, and what they gain

| Who | Their question | What bcic gives them |
| --- | --- | --- |
| Everyday Linux user | Is my boot secure? Will next year's installer boot? Why did my disk ask for its recovery key? | One verdict (green, amber, red) in plain words, with what to do |
| Dual-boot user | Will this firmware or Secure Boot update break BitLocker or my TPM-unlocked disk? | Preflight checklist and the what-if predictor |
| Lab or IT administrator | Which of our machines still lack the 2023 certificates? | JSON reports and the fleet table, one row per machine |
| Researcher or auditor | Does the log match the TPM? Which certificate approved this boot? Did anything change since boot? | Expert view: every event, the replay, the witnesses, every certificate with its fingerprint |

The benefits, in short:

- **Understanding.** Every finding has a plain explanation, exact evidence, and fix steps. Nobody has to read hexadecimal to know where they stand.
- **Trust you can check.** Claims are backed by two independent sources, and the evidence behind each claim is shown.
- **Fewer surprises.** The predictor and preflight say what an update will do before it happens: whether the machine will still boot, and whether a disk will ask for its recovery key.
- **A record over time.** History shows what changed between boots and explains why (a firmware update, a new kernel, a changed boot menu, an updated key list), and any edit to that record is detected.
- **Safety by design.** bcic cannot harm the machine: it only reads, and the operating system enforces that (Part 3, step 1).

### 2.4 Existing tools, and how bcic compares

bcic does not replace these tools; several of them are used as **cross-checks** in its tests. The table is honest in both directions.

| Tool | What it answers | Where it is better than bcic | Where bcic goes further |
| --- | --- | --- | --- |
| `mokutil` | Secure Boot on or off; lists MOK, db, dbx, PK, KEK | Can also manage MOK (enrol, delete), which bcic never does | One source only; no interpretation of the rollover, no link to the TPM record |
| `efitools` (`efi-readvar`) | Dumps PK, KEK, db, dbx | Can also write signed updates (for experts) | Shows raw lists; no Microsoft identification by fingerprint, no readiness, no witnesses |
| `sbctl` | Manages your own Secure Boot keys; signs boot files; status | The right tool to set up custom keys and sign files | Writes keys and files, bcic never does; no event log, replay or prediction |
| `tpm2-tools` (`tpm2_eventlog`, `tpm2_pcrread`) | Decodes the event log; reads PCRs | The reference decoder, broad TPM feature coverage | bcic uses it only as a test oracle; it does not compare log and TPM for you, explain events, or judge them |
| `fwupd` (`fwupdmgr security`) | Host Security ID (HSI): a platform security score across many hardware features | Covers much more hardware (flash protection, memory encryption, firmware updates) | Few rollover details; bcic shows fwupd's verdict next to its own (witness W8) |
| `chipsec` | Deep hardware and firmware configuration tests, including the flash chip | Can inspect the firmware itself, which bcic cannot | Needs a kernel driver and expert reading; not about the rollover or measured-boot evidence |
| Keylime | Remote attestation for whole fleets, continuously | Production scale, keys chained to the TPM maker, runtime file integrity (IMA) | Heavy to deploy; bcic's two-laptop attestation is small, offline and explains its result |
| `systemd-pcrlock` | Predicts PCR values to build robust TPM unlock policies | Built into systemd, covers several PCRs and many components | bcic predicts the effect of a specific db, dbx or KEK update file using the firmware's approval rules, and validated that against real firmware in a VM |

Where bcic is weaker, said plainly:

- It runs on the machine it checks, so malware with kernel access could feed it false data (attestation, step 11, narrows this).
- It cannot see inside the firmware chip.
- Its predictor models EDK2 firmware (the open-source base of most PC firmware) and was validated on OVMF (EDK2 in a virtual machine). A maker's real firmware may behave differently.
- It is Linux-only and does not fix anything.
- Its attestation key is not chained to the TPM maker's certificate, so a fully emulated TPM is not ruled out.

### 2.5 The minimum viable product and what is new

**MVP** (from [`docs/SPEC.md`](SPEC.md)): capture; our own event-log parser; PCR replay for every bank; Secure Boot state; certificate inventory for PK, KEK, db, dbx and MOK; rollover readiness; the approving certificate; dbx and SBAT state; fix steps for every non-green finding; plain, expert and JSON views. One of the approved objectives is to read the TPM event log and report every event in PCRs 0 to 7; bcic does it twice, in Python and independently in pure Bash ([`tools/bash-eventlog.sh`](../tools/bash-eventlog.sh)), and a test checks they agree event by event.

**What is new** (the innovations to lead with in the viva):

1. **Witnesses: cross-examining independent sources.** Every important fact is read from two or three independent places and compared. Disagreement becomes a finding with the evidence attached ([`lib/bcic/witness.py`](../lib/bcic/witness.py)).
2. **The firmware as our test oracle.** Our Authenticode hash of each boot program must equal the hash the firmware itself logged in PCR 4. On real hardware it does. Our parsers are also compared event by event with `tpm2_eventlog`, and with an independent Bash parser.
3. **A predictor validated against real firmware.** `bcic predict` applies an update the way EDK2 does (de-duplication, approval order, what is measured), predicts PCR 7, and says whether every boot program would still be accepted. In the lab we applied the same updates for real in a virtual machine and rebooted: **all six scenarios came out as predicted** (Part 4.3).
4. **Tamper-evident history with a drift explainer.** Each boot is a record linked by hashes to the one before; editing, deleting or reordering any record is detected. Differences between two boots are aligned event by event and explained with a rule table.
5. **Read-only as an operating-system guarantee.** The collector runs in a systemd sandbox that mounts the firmware variables read-only, and the capture records that fact as evidence (`COL.READONLY`).
6. **Two-machine attestation.** The checked machine's TPM signs PCRs 0 to 7 with a fresh challenge; the checking machine verifies the signature and that the event log replays to exactly what the TPM signed, with our own code.
7. **A signed knowledge pack.** The facts bcic compares against (Microsoft's certificate fingerprints, NIST dates) are signed with Ed25519, so a changed fact cannot pass unnoticed, and they can be updated without changing the program.
8. **Two explanations of everything, and an interface that speaks for this boot.** Plain and expert text for every finding, kept in [`texts/en.yaml`](../texts/en.yaml) so wording can change without code; Mudra's headline and buttons change with the mode and with this boot's outcome.
9. **Crypto-agility mapped to NIST IR 8547.** Every key in PK, KEK and db, and every PCR bank, mapped to NIST's post-quantum transition dates (deprecated after 2030, disallowed after 2035).

---
## Part 3. The technical execution: one boot's journey through the code

This part follows one real boot from the moment bcic is asked to check it to the moment Mudra shows the verdict. Each step names the file and the function that does the work, so you can open it and read along. Line numbers are as of 1 December 2026.

### 3.0 The map

| Where | What lives there |
| --- | --- |
| [`bin/bcic`](../bin/bcic) | A tiny Bash wrapper: puts `lib/` on Python's path and runs `python3 -m bcic` |
| [`lib/collect/collect.sh`](../lib/collect/collect.sh) | The **collector**: the only code that runs as root. Bash, 191 lines, read-only |
| [`lib/bcic/`](../lib/bcic/) | The **analyser**: Python 3, 39 files, about 5,000 lines. Never needs root |
| [`lib/bcic/parsers/`](../lib/bcic/parsers/) | Our own decoders: event log, firmware variables, signature lists, PE files, device paths, SBAT |
| [`lib/bcic/checks/`](../lib/bcic/checks/) | Checks that turn parsed facts into **findings** |
| [`lib/bcic/views/`](../lib/bcic/views/) | Output formats: plain, expert, JSON, Markdown, single-file HTML |
| [`texts/en.yaml`](../texts/en.yaml) | Every sentence a user reads, keyed by finding id (110 entries) |
| [`ui/`](../ui/) | **Mudra**: `index.html`, `app.js`, `app.css`, and the `theme/` design system |
| [`knowledge/`](../knowledge/) | The signed facts bcic compares against: Microsoft's certificates, NIST dates |
| [`schema/report.schema.json`](../schema/report.schema.json) | The contract for a report: every view reads exactly this shape |
| [`fixtures/`](../fixtures/) | Real event logs and signature lists for tests, with "golden" decodes |
| [`vm/`](../vm/) | The virtual-machine lab that checks the predictor against real firmware |
| [`tests/`](../tests/) | 25 pytest test files (plus 2 helper modules) and 2 bats files |
| [`tools/`](../tools/) | The Bash event-log reader, the knowledge-pack signer, the demo builder, the original quick capture |
| [`packaging/`](../packaging/) | Arch, Debian and Fedora packages, the boot-time systemd service, the login notification, the man page |
| [`docs/`](./) | Spec, architecture, finding catalogue, safety rules, testing routine, demo runbook, troubleshooting, this file |

The design rule that shapes everything: **collection and analysis are separate.** Only the collector touches the live machine, and only to read. Everything else works on a saved copy, the **bundle**. That makes the analysis testable (tests feed it bundles), shareable (Gaurang sends a bundle, Mana analyses it) and safe (the analyser never needs root).

```
collector (Bash, root, read-only, sandboxed)  ->  bundle (plain files + SHA256SUMS)
analyser (Python, no root, offline):  parsers -> model -> checks + witnesses -> findings -> report
views (render the report only):  plain | expert | JSON | Markdown | HTML | Mudra app | notification
```

### Step 1. Capture: copying the evidence, read-only

**Command:** `sudo bin/bcic capture -o ~/bundle`

1. [`bin/bcic`](../bin/bcic) runs [`lib/bcic/cli.py`](../lib/bcic/cli.py) `main()` (line 514), which dispatches to `capture_cmd()` (line 110). It refuses to run without root (the event log is readable only by root) and refuses a non-empty output folder.
2. `_collect()` (line 144) builds the command. If systemd is present it wraps the collector in a **transient systemd sandbox**:

   ```
   systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict
               -p PrivateNetwork=yes -p NoNewPrivileges=yes -p ReadWritePaths=<out> -- collect.sh <out>
   ```

   In plain words: the collector gets a private view of the file system in which everything is read-only except the output folder, no network, and no way to gain more privileges. With these properties `/sys/firmware/efi/efivars` is mounted read-only for the collector, so even a bug in our code could not write a firmware variable. We verified this, rather than assuming it: on Gaurang's laptop, `ProtectKernelTunables=yes` alone left the variables writable (`rw`), while the full set made them read-only (`ro`).
3. [`lib/collect/collect.sh`](../lib/collect/collect.sh) copies, section by section (the `# ---` comments mark each one):
   - **Event logs** (line 51): the firmware log from `/sys/kernel/security/tpm0/binary_bios_measurements`, and systemd's own measurement log if present.
   - **PCR values** (line 55): every bank from `/sys/class/tpm/tpm0/pcr-<bank>/<n>`, else `tpm2_pcrread`.
   - **Firmware variables** (line 67): SecureBoot, SetupMode, AuditMode, DeployedMode, PK, KEK, db, dbx, dbt, dbr, the factory defaults, the MOK lists, SbatLevelRT, BootCurrent, BootOrder, the Boot#### entries, systemd-boot's LoaderInfo and StubInfo. Copied as raw files, header included. It also records the free space in the variable store and, as **evidence of the read-only guarantee**, how the process sees the variable store mounted (`system/efivars-mount.txt`). The report turns that into the finding `COL.READONLY`.
   - **TPM capabilities** (line 87): algorithms, PCR banks, fixed properties. Never the endorsement certificates (they identify the chip).
   - **Boot programs** (line 90): every PE file on the ESP (files starting with the bytes `MZ`), with size and SHA-256, copied up to 256 MB in total.
   - **System facts** (line 119): OS release, kernel version, firmware vendor, version and date, kernel log lines about Secure Boot, lockdown state, `mokutil --sb-state`, `bootctl status`, `lsblk`.
   - **Disk encryption** (line 143): only the token lines of `cryptsetup luksDump` (which PCRs a TPM-unlocked disk is bound to), never key material.
   - **fwupd** (line 157): `fwupdmgr security --json` and `get-devices --json`, read-only commands only, serial numbers removed.
   - **Manifest and checksums** (line 168): `manifest.json` (format, version, time, boot ID, kernel, flags) and `SHA256SUMS` for every file.
   Anything that fails goes to `errors.txt` with the reason, so a gap in the evidence is visible instead of silent.
4. **Privacy:** never copied are serial numbers, system UUIDs, TPM endorsement certificates, MAC addresses and host names. `--redact` also drops Boot#### entries, the boot ID, the kernel command line and other UUIDs.

The bundle format is documented in [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) ("Bundle format v1").

### Step 2. Loading the bundle safely

**File:** [`lib/bcic/bundle.py`](../lib/bcic/bundle.py), `load()` (line 229).

A bundle is **untrusted input**: it may come from another machine, and someone may have edited it. So `load()` reads a folder or a `.tar.gz` **into memory without extracting it**, skips links, devices and paths that point outside the bundle, caps every file's size, and checks `SHA256SUMS` so a file changed after capture is noticed (`COL.CHECKSUM`). What could not be read becomes a collection issue (`COL.MISSING`, `COL.NOEFI`, `COL.BUNDLE`). The `Bundle` class (line 43) then offers `read()`, `list()`, `efivars()` and `pcrs()`.

### Step 3. Parsing: our own decoders, written from the specifications

Every parser in [`lib/bcic/parsers/`](../lib/bcic/parsers/) follows the same rule: it takes raw bytes, **bounds-checks every length and offset**, and returns the decoded data plus a list of problems. It **never raises an exception** on malformed input. A broken file becomes an `info` finding saying what could not be read; it never crashes the tool. Fuzz tests feed thousands of random and corrupted inputs to check this (Part 4).

**The event log**, [`parsers/eventlog.py`](../lib/bcic/parsers/eventlog.py), `parse()` (line 234). Source: the TCG PC Client Platform Firmware Profile specification.

- The first event always uses the old SHA-1 layout: `PCRIndex u32, EventType u32, Digest[20], EventSize u32, Event`. (`u32` means a 4-byte unsigned number, stored little-endian: lowest byte first.)
- If that event is `EV_NO_ACTION` and its data starts with `Spec ID Event03`, the log is **crypto-agile**. The Spec ID event lists every hash algorithm in the log and its digest size (`_parse_spec_id`). Every later event is `PCRIndex, EventType, Count, Count x (AlgorithmId u16, Digest), EventSize, Event` (`_parse_agile_events`, line 288).
- **Digest sizes come only from that table, never from constants**, so a log with an algorithm we have never heard of still parses. A digest count above 32 is treated as corruption (`MAX_DIGESTS`).
- `decode()` (line 179) understands the event types bcic needs: firmware variables (`UEFI_VARIABLE_DATA`: GUID, name length, data length, UTF-16 name, data), boot programs (`UEFI_IMAGE_LOAD_EVENT`: address, length, link address, device path), separators, text events, and the `StartupLocality` event.
- Trailing bytes that cannot form an event become a problem note, never an exception (`_stop`, line 267).

**Device paths**, [`parsers/devicepath.py`](../lib/bcic/parsers/devicepath.py), `parse()` (line 87). A device path is the firmware's description of where a boot program came from: a chain of nodes, each `Type, SubType, Length`. We decode Hard Drive nodes (which partition) and File Path nodes (which file, in UTF-16), and recognise programs from the **firmware volume** (built into the firmware itself, never on disk).

**Firmware variables**, [`parsers/efivar.py`](../lib/bcic/parsers/efivar.py), `parse()` (line 70): split off the 4-byte attribute header; `as_bool()` for SecureBoot-style flags.

**Signature lists**, [`parsers/esl.py`](../lib/bcic/parsers/esl.py), `parse()` (line 62). PK, KEK, db, dbx and the MOK lists are each a run of `EFI_SIGNATURE_LIST`s: a type GUID (X.509 certificate or SHA-256 hash), the list size, header size and entry size, then entries, each an owner GUID plus data. Every list is validated: size at least 28 plus the header, the entries fit exactly, nothing runs past the buffer. GUIDs use the UEFI byte order (`uuid.UUID(bytes_le=...)`).

**Certificates**, [`lib/bcic/certs.py`](../lib/bcic/certs.py), `parse_cert()` (line 94) and `identify()` (line 130). The `cryptography` library reads each X.509 certificate: subject, issuer, serial, validity, key type and size, signature algorithm, SHA-1 and SHA-256 fingerprints. **Microsoft certificates are identified by the SHA-256 fingerprint of their exact bytes, never by name**, because anyone can make a certificate merely called "Microsoft Corporation UEFI CA 2011". Test Platform Keys are flagged by the "DO NOT TRUST" / "DO NOT SHIP" markers (PKfail).

**Boot programs**, [`parsers/pe.py`](../lib/bcic/parsers/pe.py), `parse()` (line 58) and `PeImage.authenticode()` (line 41). Source: Microsoft's Authenticode PE specification. The **Authenticode hash** is the fingerprint Secure Boot and measured boot use for a program. It is a hash of the file that skips the parts a signature changes: the checksum field, the certificate-table entry and the certificate table itself. The parser works out the byte ranges to hash (headers, then each section sorted by file position, then any trailing bytes), handling both PE32 and PE32+ layouts, and reads the certificate table: a sequence of `WIN_CERTIFICATE` entries, 8-byte aligned, each holding a PKCS#7 signature. A file can carry several signatures; that is how a shim can be signed by both the 2011 and the 2023 Microsoft CA.

**SBAT**, [`parsers/sbat.py`](../lib/bcic/parsers/sbat.py): `SbatLevelRT` is CSV text; its first line is `sbat,1,<date>`.

### Step 4. The model: everything parsed once

**File:** [`lib/bcic/model.py`](../lib/bcic/model.py), `build()` (line 86).

`build()` parses the bundle once into a `Model` (line 63): the event log, the variables, the key stores with their certificates (`Store`, line 55), the TPM's PCR values, the replay (step 5) and its comparison, system facts, and the **authorities**: `authorities()` (line 32) picks the PCR 7 `EV_EFI_VARIABLE_AUTHORITY` events, which record the exact db entry (owner GUID plus certificate) that approved each boot program, and identifies each certificate. Every check reads from the model; none re-parses.

### Step 5. Replay: is the record genuine?

**File:** [`lib/bcic/replay.py`](../lib/bcic/replay.py), `replay()` (line 60) and `compare()` (line 128).

`replay()` recomputes every PCR from the log, once per bank the log carries:

- every PCR starts at zero, except PCR 0, whose last byte is the **locality** from the `StartupLocality` event if there is one (`start_value`, line 42: the locality says which part of the platform started the measurement chain);
- `EV_NO_ACTION` events are informational and never extended;
- for every other event, `pcr = H(pcr || digest)` with that bank's hash.

`compare()` then puts each recomputed value next to the TPM's:

- PCRs 0 to 7 must **match**. A difference is a red finding (`MB.REPLAY`).
- PCRs 8 to 15 can be extended later by software outside the firmware's log (systemd in PCR 11, disk unlocking in PCR 15, the kernel's integrity subsystem IMA in PCR 10). If systemd's own measurement log is in the bundle (`parse_measure_log`, line 98), its records are replayed on top; otherwise a difference there is reported as **"extended after boot, not checked"**, not as a mismatch.
- PCRs 16 to 23 are not boot PCRs and are not checked.

On Gaurang's laptop all 16 of PCRs 0 to 15 match.

### Step 6. Checks: turning facts into findings

**Files:** [`lib/bcic/findings.py`](../lib/bcic/findings.py) and [`lib/bcic/checks/`](../lib/bcic/checks/).

A **finding** (the `Finding` dataclass, `findings.py` line 78) is one checked fact: a stable `id` (such as `RO.KEK2023`), a `severity` (green, amber, red, or info), a `category`, a short `title`, a `plain` explanation, an `expert` line with exact values, `fix` steps, `evidence` (label, value, source: the bytes behind the claim), the `witnesses` involved, and `refs`. Checks decide the severity and write the expert facts; the title, plain text and fix steps come from [`texts/en.yaml`](../texts/en.yaml) through `make()` (line 100), keyed by id, with variants such as `SB.STATE@off` for different outcomes of the same check. The overall verdict is the **worst non-info severity** (`worst()` line 110, `verdict()` line 115), and the exit code follows it: 0 green, 1 amber, 2 red, 3 could not analyse. All 48 finding ids are catalogued in [`docs/FINDINGS.md`](FINDINGS.md).

The checks, in the order [`report.py`](../lib/bcic/report.py) runs them:

| File | Findings | What it decides |
| --- | --- | --- |
| [`checks/secureboot.py`](../lib/bcic/checks/secureboot.py) | `SB.STATE`, `SB.PK.TEST`, `SB.PK.OWNER` | Secure Boot on (green), off (amber) or in Setup Mode (red, anyone can enrol keys); a test PK (red); who owns the PK (factory default, named for the maker, or custom) |
| [`checks/measured.py`](../lib/bcic/checks/measured.py) | `MB.LOG`, `MB.REPLAY`, `MB.SEPARATOR`, `MB.QUIRK`, `MB.UNKNOWN` | The log's format, banks and event count; the replay against the TPM; separators that signal a firmware error; odd event data; unknown event types (still replayed) |
| [`checks/rollover.py`](../lib/bcic/checks/rollover.py) | `RO.KEK2023`, `RO.DB.UEFICA2023`, `RO.DB.UEFICA2011`, `RO.DB.OPTIONROM2023`, `RO.DB.WINDOWS`, `RO.BOOT.APPROVER`, `RO.DBX`, `RO.SBAT`, `RO.NVRAM` | Which 2011 and 2023 certificates are trusted (present by fingerprint **and** not revoked in dbx, `trusted_ids()` line 23); which certificate approved this boot (green for a 2023 or the owner's own key, amber for 2011 only); dbx size; SBAT level; free variable space (amber under 10%) |
| [`checks/esp.py`](../lib/bcic/checks/esp.py) | `RO.SHIM.SIGNERS` | Which Microsoft CA signed each boot loader on disk, checked cryptographically with the CA's public key, never by name |
| [`checks/encryption.py`](../lib/bcic/checks/encryption.py) | `LUKS.TPM`, `LUKS.AT.RISK` | Disks that unlock with the TPM, which PCRs they are bound to, and whether they will ask for the recovery key (bound to PCR 7 and the key lists changed since boot) |
| [`checks/preflight.py`](../lib/bcic/checks/preflight.py) | `PF.WINDOWS`, `PF.BITLOCKER` | Windows on the same machine (a "Windows Boot Manager" boot entry) and BitLocker partitions, which also seal to PCR 7 |

### Step 7. Witnesses: the cross-examination

**File:** [`lib/bcic/witness.py`](../lib/bcic/witness.py), `evaluate()` (line 54).

This is the project's central idea. Each witness compares independent sources for one fact. "Now" sources are read at capture time; "boot" sources were recorded while the machine started.

| Witness | Fact | Sources compared | Code |
| --- | --- | --- | --- |
| **W1** | Secure Boot was on at start-up | the `SecureBoot` variable now; the value measured into PCR 7 at boot; the kernel's log line at boot | `_w1`, line 69. Disagreement is red |
| **W2** | PK, KEK, db, dbx are what the machine started with | the variable files now; the exact bytes measured into PCR 7 | `_w2`, line 107. Changed means the next boot's PCR 7 will differ (amber). It also detects a firmware quirk: hashing only the variable data instead of the whole structure |
| **W3** | The boot record is genuine | the replay of the log; the TPM's PCR values | `_w3`, line 153 (with `MB.REPLAY`) |
| **W4** | The boot programs on disk are the ones that ran | our Authenticode hash of each ESP file; the PCR 4 digest the firmware logged | `_w4`, line 176. A kernel replaced since boot (an update waiting for a restart) is recognised, and `_next_boot()` (line 235) says whether the firmware would accept it at the next start |
| **W5** | Machine Owner Keys are unchanged | `MokListRT` now; the MokList measured into PCR 14 | `_w5`, line 252 |
| **W6** | The SBAT level is unchanged | `SbatLevelRT` now; the SbatLevel measured into PCR 7 | `_w6`, line 269 |
| **W8** | Overall posture | bcic's findings; fwupd's HSI attributes (Secure Boot, PK, db, PCR 0 reconstruction) | `_w8`, line 286. Shown side by side when they differ |
| **W9** | The report is what the TPM signed | the TPM quote; the replay of the bundle's log | `attest.py` (step 11) |

W7 (boot files against the package manager) was designed but not built: on Arch the ESP files are copies made by hooks, so the comparison would be weak.

**W4 is also our strongest correctness test.** The firmware computes the Authenticode hash of every boot program it runs and logs it in PCR 4. If our `pe.py` computed it differently by even one byte, W4 would never match. On Gaurang's real laptop it matches, so the firmware itself confirms our PE parser.

### Step 8. Report assembly and the outcome

**Files:** [`lib/bcic/report.py`](../lib/bcic/report.py), `analyse()` (line 358); [`lib/bcic/modes.py`](../lib/bcic/modes.py).

`analyse()` runs everything in order: collection findings, the model, the checks, the witnesses, encryption (told whether W2 saw the key lists change), preflight, the knowledge-pack finding, crypto-agility, then optionally history, prediction and attestation. It returns one JSON-shaped report: machine facts, verdict, findings, the PCR table, every event in PCRs 0 to 7, witnesses, certificate inventory, readiness rows, agility, preflight items, knowledge-pack status, and the **outcome**.

`modes.outcome()` (line 28) sorts every boot into one of seven outcomes, first match wins: **unreadable**, **problem** (a red finding), **off** (Secure Boot off), **updated** (something that starts the computer changed after it started), **not-ready** (2023 certificates missing), **attention** (anything else amber), **secure**. `texts_for()` (line 91) then picks Mudra's headline, line and button text for each mode from `MODE.<mode>@<outcome>` entries in `texts/en.yaml`, with this boot's numbers filled in. That is why the same screen reads differently on every machine.

The report's shape is fixed by [`schema/report.schema.json`](../schema/report.schema.json); a test validates every report against it.

### Step 9. Views and Mudra: showing the result

**Files:** [`lib/bcic/views/`](../lib/bcic/views/), [`ui/`](../ui/), [`lib/bcic/app.py`](../lib/bcic/app.py).

Views **only render**; they never compute. `plain.py` and `expert.py` print text, `json.py` prints the report, `markdown.py` writes a redacted summary for a forum post (it removes the bundle path, boot ID and every UUID except the published standard GUIDs), and `html.py` `render()` (line 55) builds a **single self-contained HTML file**: Mudra's page with its CSS, scripts, fonts and images inlined, and the report injected as `window.BCIC_REPORT`, so the file opens offline in any browser.

**Mudra** ([`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/app.css`](../ui/app.css), design decisions in [`ui/DESIGN.md`](../ui/DESIGN.md)):

- **The key ring.** Five glass keys, `MODES = ["history", "plain", "verdict", "expert", "whatif"]` (`app.js` line 6). Clicking a key turns the ring until that key is in the centre (`spin()`, line 389); arrow keys and sideways swipes work too. Each mode's headline, line and button change with this boot's outcome (`words()`, line 377).
- **The views:** `verdictView` (line 71: the verdict and what to do), `plainView` (141: every finding in plain words, two columns), `expertView` (209: facts, evidence, witnesses, the PCR readout, the event table), `historyView` (248), `whatifView` (280: the prediction and the preflight checklist).
- **The launch:** a spark, a typed line, a glass key with an iridescent edge that flies into the centre slot; about 3 seconds of pure CSS, skipped by a click, by `?report-only`, or by the system's reduce-motion setting.
- **The chime:** three soft sine tones synthesised with the Web Audio API (`chime()`, line 504), played only in the app window.
- **The live background:** a canvas of grainy orbs riding slow waves that loops seamlessly every 20 seconds (from line 534), invisible over the hero and still under reduce-motion.

[`lib/bcic/app.py`](../lib/bcic/app.py) opens Mudra in a desktop window with **pywebview** (a small library that shows a web page in a native window) and exposes `export_html()`, `save_summary()` and `open_bundle_folder()` to the page. `notify()` (line 86) sends a desktop notification with the verdict and an "Open report" button. [`packaging/systemd/bcic-collect.service`](../packaging/systemd/bcic-collect.service) captures and analyses at every boot under the same sandbox, and [`packaging/autostart/bcic-notify.desktop`](../packaging/autostart/bcic-notify.desktop) shows the notification at login.

### Step 10. H1, the what-if predictor: what will an update do?

**Files:** [`lib/bcic/predict.py`](../lib/bcic/predict.py); `predict_cmd()` in `cli.py` (line 428). **Command:** `bcic predict BUNDLE --scenario add-2023` or `--update FILE`.

The model is EDK2's own code (`AuthService.c` and `DxeImageVerificationLib`), read before this was written, as the docstring at the top of `predict.py` explains. The steps:

1. **Read the update** (`strip_auth_header()`, line 57). A signed update starts with an `EFI_VARIABLE_AUTHENTICATION_2` header (a timestamp and a PKCS#7 signature); skip it, and the rest is a signature list.
2. **Append it the way EDK2 does** (`append()`, line 78): an entry already present in a list of the same type and size is dropped (de-duplication); the rest form new lists appended after the existing data.
3. **Rebuild PCR 7** (`replay_pcr7()`, line 126): replace the measured contents of the changed variable with the new contents (`variable_event()`, line 115), keep every other event, replay PCR 7 for every bank. If the firmware has the quirk W2 detected, the prediction uses it too (`_digest`, line 119).
4. **Re-judge every boot program** (`approve()`, line 206, EDK2's order): a signature that chains to a certificate in dbx rejects the whole program; otherwise the first signature that chains to a db certificate approves it, and **that db entry is what PCR 7 records**, so a change of approver changes PCR 7 too. A program's own hash in dbx rejects it; in db approves it. Programs from the firmware volume always run. Programs approved by shim or MOK rather than db are judged only against dbx (shim checks dbx too), and anything the model cannot judge is listed, not guessed (`predict()`, line 296).
5. **Consequences:** if PCR 7 changes, every disk sealed to PCR 7 will ask for its recovery key once (`H1.LUKS`); if a boot program would be refused, the machine would not start (`H1.BOOT`, red).

The built-in scenarios (line 106) are `add-2023` (the 2023 KEK and db certificates), `revoke-uefi-2011` and `revoke-windows-pca-2011` (the BlackLotus mitigation). Before trusting its own prediction, the predictor checks that its approval model **reproduces the approvers this boot actually logged** (`model_matches_log`); if not, it says so and predicts PCR 7 from the variable changes alone.

**Ground truth** ([`vm/lab.py`](../vm/lab.py), [`vm/ground-truth.sh`](../vm/ground-truth.sh)): in a virtual machine with OVMF firmware and a software TPM, the lab captures a boot, predicts, applies the same update for real, reboots, reads PCR 7, and writes predicted against actual to [`vm/results.tsv`](../vm/results.tsv). Results in Part 4.3.

### Step 11. H3-lite, attestation: proving it to a second machine

**File:** [`lib/bcic/attest.py`](../lib/bcic/attest.py); `attest_cmd()` in `cli.py` (line 314).

The problem it solves: bcic runs on the machine it checks, so malware with kernel access could feed it a clean-looking story. Attestation moves the judgement to a second machine.

1. **Challenge** (checking machine): `new_nonce()` (line 48), 32 random bytes. A **nonce** is a number used once; it proves the answer is fresh, not replayed from earlier.
2. **Quote** (checked machine, root): `make_quote()` (line 64) captures a bundle, then asks the TPM for a **temporary** endorsement key and attestation key (`tpm2_createek`, `tpm2_createak`) and a **quote**: the TPM signs PCRs 0 to 7 together with the nonce (`tpm2_quote`). Temporary objects are flushed; nothing is stored in the TPM.
3. **Verify** (checking machine, no TPM needed), `verify()` (line 192), with bcic's own code:
   - the RSA signature over the quote verifies with the attestation key (`signature_ok()`, line 155; the TPM's signature format is unwrapped by `unwrap_signature()`, line 143);
   - the quote structure is parsed field by field, bounds-checked (`parse_attest()`, line 108): magic number, type "quote", the nonce, clock and reset counters, the PCR selection, the PCR digest;
   - the nonce is ours (fresh), the selection is exactly PCRs 0 to 7 of the bank;
   - **the bundle's event log replays to exactly the PCR digest the TPM signed.** This ties the whole report to the chip.
   - `tpm2_checkquote`, if installed, is only a cross-check (`checkquote()`, line 231).

Findings `AT.QUOTE`, `AT.REPLAY`, `AT.KEY`, and witness W9. The honest limit is `AT.KEY`: the attestation key is not chained to the TPM maker's endorsement certificate, so a machine that emulates an entire TPM in software is not ruled out. It does stop the common case: a report edited, or made up, by software on a machine whose real TPM signs. Tested against `swtpm`, a software TPM.

### Step 12. The knowledge pack: facts that can be trusted and updated

**Files:** [`lib/bcic/knowledge.py`](../lib/bcic/knowledge.py), [`tools/knowledge-sign.py`](../tools/knowledge-sign.py), [`knowledge/`](../knowledge/).

bcic's judgements depend on facts: which fingerprint is Microsoft's UEFI CA 2023, when NIST deprecates RSA. If someone changed those facts, bcic would give wrong answers with full confidence. So the facts live in a **pack**: `MANIFEST.json` lists every file with its SHA-256, and `MANIFEST.sig` is an **Ed25519** signature over the manifest's exact bytes (Ed25519 is a modern, fast public-key signature scheme). `verify()` (line 36) checks the signature with the public key built into bcic (line 24), then every file's hash, and that no unlisted file was added. `active()` (line 80) uses the newest valid pack from the system or user folders, else the shipped one; a shipped pack that fails is reported red (`KN.PACK`). The private signing key is not in the repository.

### Step 13. H2, history and drift: what changed between boots

**File:** [`lib/bcic/history.py`](../lib/bcic/history.py); `history_cmd()` in `cli.py` (line 254).

- `add()` (line 98) stores one record per boot: sequence number, boot ID, time, verdict, the SHA-256 of that boot's event log and report (copies of both are stored next to it), the PCR values, the previous record's hash (`prev`), and its own `hash` = SHA-256 of the record's canonical JSON (`record_hash()`, line 44; `canonical()` sorts keys so the same record always gives the same bytes). The same boot is recorded once.
- `verify()` (line 67) walks the chain and names the first broken record: edited (hash mismatch), reordered or replaced (sequence), removed (gap, or a `prev` that does not point back), or a stored log or report changed.
- `diff()` (line 190) aligns two boots' event logs PCR by PCR with Python's `difflib` (by event type and what the event names) and explains each difference with `classify()` (line 150): PCR 0 firmware blobs = firmware updated; PCR 1 BootOrder or Boot#### = boot menu changed; PCR 4 = boot loader or kernel updated; PCR 7 db/dbx = key lists updated; PCR 7 authority = a different certificate approved the boot; PCR 8/9 = GRUB commands or files; PCR 14 = MOK changed. **A change no rule explains is listed as unexplained, never hidden.**

Honest limit: root can rewrite the whole chain consistently, and deleting the newest record leaves a valid shorter chain. Anchoring the newest hash with a TPM quote is the planned fix.

### Step 14. H6, crypto-agility: ready for post-quantum?

**File:** [`lib/bcic/agility.py`](../lib/bcic/agility.py), `analyse()` (line 46), with [`knowledge/nist-ir8547.json`](../knowledge/nist-ir8547.json).

It lists the active PCR banks (`active_banks()`), the algorithms the TPM supports (`tpm_algorithms()`), and every PK, KEK and db certificate's key type and size, and maps each to NIST IR 8547 (`nist_status()`): quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA) are **deprecated after 2030 and disallowed after 2035**. A large enough quantum computer could forge RSA and elliptic-curve signatures, and every link of today's boot chain rests on them, so the report says what would have to change, layer by layer. Findings `CA.BANKS`, `CA.KEYS`, `CA.TPM.ALGS`.

### Step 15. Fleet, preflight and "Get help"

- **Fleet** ([`lib/bcic/fleet.py`](../lib/bcic/fleet.py)): `bcic fleet *.json` puts many machines' reports in one table, one row per machine, one column per readiness item and witness.
- **Preflight** ([`lib/bcic/checks/preflight.py`](../lib/bcic/checks/preflight.py), `preflight()` line 70): before an update, what to check and have ready: KEK 2023 present, room in the variable store, TPM-unlocked disks and their recovery keys, Windows and BitLocker on the same machine.
- **Get help** ([`lib/bcic/views/markdown.py`](../lib/bcic/views/markdown.py)): `bcic analyse BUNDLE --markdown` writes a redacted summary to paste into a forum post; Mudra has a button for it.

---

## Part 4. How we know it works

### 4.1 Automated tests

[`tests/`](../tests/) holds 25 pytest test files, 2 helper modules and 2 bats files (bats is a test framework for shell scripts). On 1 December 2026 the full suite passed in both test images (Ubuntu 24.04, the continuous-integration image, and Arch Linux, the laptops' system): **360 passed, 1 skipped** (the skipped test checks that capture refuses to run without root, which cannot be tested inside a container that runs as root). All bats tests pass and `shellcheck` reports nothing on every shell script.

What the tests check, by kind:

- **Differential tests against an independent decoder.** For each of the 7 event logs in [`fixtures/eventlog/`](../fixtures/eventlog/), taken from the tpm2-tools project's test suite (Arch Linux, Fedora with systemd-boot, Ubuntu on Google Cloud, a SHA-1-only log, and others), our parser must match the "golden" decode made by `tpm2_eventlog`, event by event: PCR, type, every digest, and the replayed PCR table (`test_eventlog.py`, `golden.py`).
- **The Bash parser** must agree with the Python parser on every fixture, event by event (`tests/eventlog.bats`).
- **Fuzz tests** feed generated and corrupted inputs to every parser (the Hypothesis library, 300 generated inputs per property; plus every fixture log cut short at hundreds of points and with random bytes flipped) and require no exception and no hang (`test_fuzz.py`, `test_eventlog_fuzz.py`).
- **Real captures** from Gaurang's laptop (`test_captures.py`), including: our Authenticode hash equals the PCR 4 digest for every unchanged boot program.
- **Every module**: replay, signature lists, PE, witnesses, rollover, encryption, preflight, predictor, history (tampering in every way the chain should detect), attestation (against `swtpm`), knowledge pack (a changed fact must fail), modes, the app, the fleet table.
- **Every report validates against the schema**, and every text in Mudra starts with a capital letter or a digit.

A separate **error sweep** runs every command and view on every bundle (the real captures, the lab's virtual-machine bundles, and each fixture log wrapped as a bundle), and flags any Python traceback, any unexpected exit code and any JSON report that does not match the schema.

### 4.2 Real hardware: Gaurang's laptop

Dell Inspiron 13 5310, firmware Dell 2.23.1 (10/04/2023), Arch Linux, kernel 7.3.6, Intel TPM with the SHA-256 bank, Secure Boot on with the owner's own keys plus Microsoft's. From its captures:

- crypto-agile event log, 156 events, 51 of them in PCRs 0 to 7;
- **PCRs 0 to 15 replay exactly** to the TPM's values;
- **our Authenticode hash equals the firmware's PCR 4 digest** for the unchanged boot programs (W4);
- the approving certificate is the owner's "Database Key" (green), and all seven Microsoft certificates bcic knows are present and trusted;
- the sandbox made the firmware variables read-only with the full property set (`ro`), but not with `ProtectKernelTunables=yes` alone (`rw`);
- after a kernel update without a restart, bcic recognised that the kernel on disk had replaced the one that booted, reported "updated", and checked that the firmware would accept the new kernel at the next start;
- the history chain verified, and the login notification worked.

### 4.3 The virtual-machine lab: the predictor against real firmware

Environment ([`vm/results.tsv`](../vm/results.tsv)): edk2-ovmf 202608-1, QEMU 11.1.3, swtpm 0.10.2. For each scenario the lab captured a boot, predicted, applied the update for real, rebooted and read PCR 7 from the TPM.

| Scenario | What it does | Prediction | What really happened |
| --- | --- | --- | --- |
| add-2023 | Add the 2023 KEK and db certificates | PCR 7 `197d164cd5a927d5...` | Same value; boots |
| add-duplicate | Add certificates already present | PCR 7 `197d164cd5a927d5...` (duplicates dropped) | Same value; boots |
| revoke-uefi-2011 | Put UEFI CA 2011 in dbx | PCR 7 `6105364427c83c28...` | Same value; boots |
| revoke-windows-pca-2011 | The BlackLotus mitigation | PCR 7 `05b430e7b65f3d26...` | Same value; boots |
| revoke-a-dual | Revoke one CA of a dual-signed boot loader | Will not boot | Did not boot |
| revoke-b-dual | Revoke the other CA | Will not boot | Did not boot |

The last two answer a question we were told to test rather than assume: under EDK2's rules, revoking **either** CA of a dual-signed program rejects it, even though the other signature is still valid. The firmware agreed.

[`vm/states.tsv`](../vm/states.tsv) records bcic's verdict on four rollover states of the same virtual machine: the "2011 world" is amber (KEK 2023 and UEFI CA 2023 missing); the "2023 world" is green, and stays green with Windows PCA 2011 or UEFI CA 2011 revoked.

### 4.4 Speed

Measured on Mana's laptop inside the Arch test container (Python 3.14, 10 cores), on Gaurang's 18 MB capture: `bcic analyse` about 0.7 s (1.2 s on the first, cold run), `bcic predict --scenario add-2023` 0.8 s, `bcic report` (the HTML file) 0.7 s. The whole test suite takes about 50 s.

---
## Part 5. Reference

### 5.1 PCR cheat sheet

Which program extends each PCR on a typical Linux PC (TCG PC Client specification for 0 to 7; Linux conventions for 8 to 15):

| PCR | Extended by | What it records | Where bcic uses it |
| --- | --- | --- | --- |
| 0 | Firmware | The firmware's own code and version | Replay (W3); drift "firmware updated" |
| 1 | Firmware | Firmware configuration: settings, BootOrder and Boot#### entries, hardware tables | Drift "boot menu changed" |
| 2 | Firmware | Code from add-in cards (option ROMs) | Drift "add-in card firmware" |
| 3 | Firmware | Add-in card configuration | Replay |
| 4 | Firmware, shim | Every boot program, by Authenticode hash, and each boot attempt | W4; predictor; drift "boot loader or kernel updated" |
| 5 | Firmware | Boot configuration and the disk's partition table | Drift "partitions changed" |
| 6 | Firmware | Platform-specific events (rarely used) | Replay |
| 7 | Firmware, shim | Secure Boot policy: SecureBoot, PK, KEK, db, dbx, and the entry that approved each program; shim adds its own (SbatLevel, MOK entries) | W1, W2, W6; approver; predictor; disk-unlock risk |
| 8 | GRUB | Commands GRUB ran, kernel command line | Drift |
| 9 | GRUB | Files GRUB read (kernel, initrd) | Drift |
| 10 | Linux IMA | Files measured at run time | "Extended after boot" |
| 11 | systemd-stub, systemd | Unified kernel image parts, boot phases | "Extended after boot", or replayed from systemd's log |
| 12 | systemd-stub | Kernel command line, credentials | Same |
| 13 | systemd-stub | System extension images | Same |
| 14 | shim | MokList, MokListX, MokSBState | W5 |
| 15 | systemd | Disk volume keys, machine ID, file systems | Same as 11 |
| 16 to 23 | Debug, dynamic launch, applications | Not part of the boot chain | Not checked |

### 5.2 Glossary

- **AK (attestation key).** A key the TPM creates to sign quotes. It never leaves the TPM.
- **Attestation.** Proving to another machine what booted, using a TPM quote.
- **Authenticode.** Microsoft's signature format for PE files. The **Authenticode hash** skips the checksum, the certificate-table entry and the certificate table, so signing a file does not change its hash.
- **Bank (PCR bank).** One set of PCRs per hash algorithm (SHA-1, SHA-256...).
- **BitLocker.** Windows disk encryption; usually seals its key to PCR 7 (and others) when Secure Boot is on.
- **Boot#### / BootOrder.** Firmware variables listing boot options and their order.
- **Boot loader.** A program that loads the operating system (GRUB, systemd-boot).
- **Bootkit.** Malware that runs before the operating system.
- **Bundle.** bcic's saved copy of the evidence: a folder (or `.tar.gz`) of plain files with `SHA256SUMS`.
- **CA (certificate authority).** A key whose certificate vouches for other certificates.
- **CEL (Canonical Event Log).** A TCG format; systemd writes its measurement log as CEL-JSON.
- **Certificate (X.509).** A signed statement binding a public key to a name, with validity dates.
- **Chain of trust.** Each stage verifies the next before running it.
- **Collector.** `lib/collect/collect.sh`, the only root code in bcic.
- **CRTM (Core Root of Trust for Measurement).** The first code that runs and starts the measurement chain; it must be trusted because nothing measures it.
- **Crypto-agile log.** An event log that records a digest for every PCR bank in every event.
- **db, dbx, dbt, dbr.** Allowed list, forbidden list, timestamp list, recovery list. bcic reads all four; db and dbx matter most.
- **DER.** The binary encoding of certificates.
- **Device path.** The firmware's description of where something is (disk, partition, file).
- **EDK2 (EDK II).** The open-source UEFI firmware code that most PC firmware is built from. **OVMF** is EDK2 built for virtual machines.
- **Ed25519.** A modern public-key signature scheme; signs bcic's knowledge pack.
- **efivarfs.** The Linux file system at `/sys/firmware/efi/efivars/` that shows firmware variables as files.
- **EK (endorsement key).** The TPM's identity key; its certificate comes from the TPM maker. bcic never copies it.
- **ESL (EFI_SIGNATURE_LIST).** The format of PK, KEK, db, dbx and MOK lists.
- **ESP (EFI system partition).** The small FAT partition where boot programs live.
- **Event log.** The firmware's list of every measurement, at `/sys/kernel/security/tpm0/binary_bios_measurements`.
- **Event types** bcic leans on: `EV_NO_ACTION` (information, not extended), `EV_SEPARATOR` (end of the pre-boot phase), `EV_EFI_VARIABLE_DRIVER_CONFIG` (a Secure Boot variable's contents), `EV_EFI_BOOT_SERVICES_APPLICATION` (a boot program), `EV_EFI_VARIABLE_AUTHORITY` (the entry that approved a program).
- **Extend.** The only way to change a PCR: `new = H(old || digest)`.
- **Finding.** One checked fact in bcic's report, with severity, plain and expert text, fix steps and evidence.
- **Firmware.** The code in the motherboard's flash chip that starts the computer (UEFI on modern PCs).
- **Firmware volume.** Code built into the firmware image itself; EDK2 runs it without checking db or dbx.
- **fwupd, HSI, LVFS.** Linux's firmware-update service, its Host Security ID score, and the vendor firmware service it downloads from.
- **GRUB.** The most common Linux boot loader.
- **GUID.** A 128-bit identifier; in UEFI it names variable namespaces, signature types and owners.
- **Hash.** A fixed-size fingerprint of data (SHA-256 gives 32 bytes); any change to the data changes it completely.
- **IMA.** Linux's Integrity Measurement Architecture; measures files at run time into PCR 10.
- **KEK (Key Exchange Key).** Keys allowed to update db and dbx.
- **Locality.** Which part of the platform issued a TPM command; the start-up locality sets PCR 0's initial value.
- **LUKS, systemd-cryptenroll.** Linux disk encryption, and the tool that enrols a TPM-sealed key bound to chosen PCRs.
- **Measured boot.** Recording a hash of every stage in the TPM before running it.
- **MOK, MokManager, MokListRT.** shim's owner-controlled key list, the boot-time tool that edits it, and the copy Linux can read.
- **Nonce.** A random number used once, to prove freshness.
- **NVRAM.** The small writable flash where firmware variables live; space is limited.
- **Option ROM.** Firmware on an add-in card (graphics, network), run by the PC's firmware at start-up.
- **PCA (Production Certificate Authority).** Microsoft's name for the CA that signs Windows boot managers.
- **PCR (Platform Configuration Register).** A TPM register that can only be extended.
- **PE (Portable Executable).** The file format of UEFI programs (and Windows `.exe` files).
- **PK (Platform Key).** The single owner key of a machine's Secure Boot.
- **PKCS#7.** The container format for signatures and their certificates.
- **Quote.** A TPM-signed statement of PCR values plus a nonce.
- **Replay.** Recomputing PCR values from the event log to compare with the TPM.
- **SBAT.** Revocation of boot components by generation number, used by shim.
- **Sealing.** TPM storage of a secret that is released only when chosen PCRs have the expected values.
- **Secure Boot modes.** Setup Mode (no PK: no protection), User Mode (enforcing), Audit and Deployed Modes.
- **shim.** The Microsoft-signed first-stage Linux boot loader that carries the distribution's own key.
- **swtpm.** A software TPM, used in tests and the VM lab.
- **systemd-boot, systemd-stub, UKI.** A simple UEFI boot loader; the stub that turns a kernel, initrd and command line into one signed **unified kernel image**.
- **TCG (Trusted Computing Group).** The industry body that writes the TPM and event-log specifications.
- **TPM (Trusted Platform Module).** The security chip that holds PCRs, seals secrets and signs quotes.
- **UEFI.** The modern firmware standard that replaced BIOS.
- **Witness.** In bcic, one independent source for a fact; two or more witnesses are compared.

### 5.3 Viva questions, with answers

**1. What does bcic do, in one sentence?**
It checks, using at least two independent sources for every claim, whether a Linux computer started securely and whether it is ready for the 2026 Secure Boot certificate change, explains the answer in plain and expert words, and predicts what an update will do before it is installed, without ever writing anything.

**2. What is the difference between Secure Boot and measured boot?**
Secure Boot decides: it refuses programs that are not signed by a trusted key, and keeps no record. Measured boot records: each stage's hash is extended into a TPM PCR before it runs, and the event log lists what was measured. bcic reads Secure Boot's lists and checks them against measured boot's record.

**3. Why does a db or dbx update change PCR 7, and why does that matter?**
At every start the firmware measures the exact contents of SecureBoot, PK, KEK, db and dbx into PCR 7. Change one byte of db and PCR 7 is different at the next start. A disk whose key is sealed to PCR 7 (LUKS with TPM unlocking, or BitLocker) will then not unlock automatically and asks for its recovery key once. bcic warns about this before it happens (`LUKS.AT.RISK`, `H1.LUKS`).

**4. Firmware does not check expiry dates. So why does the rollover matter?**
Because new things are signed only with the 2023 certificates. A future shim signed only by UEFI CA 2023 will not start on a machine without that certificate in db, and future db and dbx updates signed with the 2023 KEK cannot be installed without it. Nothing breaks on the expiry date; machines fail later, at an update or a reinstall, which is harder to diagnose.

**5. Why do Linux machines depend on Microsoft's certificates?**
PCs ship with Microsoft's certificates in db because Windows needs them. Distributions get their small first-stage loader, shim, signed by Microsoft's UEFI CA so it starts on those PCs out of the box; shim then checks the rest with the distribution's own key.

**6. What is a witness, and why insist on two?**
A witness is one independent source for a fact: the variable now, the measurement at boot, the kernel's log, the file on disk. One source can be wrong or changed; two independent sources agreeing is evidence, and their disagreement tells you something happened (a change since boot, a forged log, a replaced file). For example, W1 compares three sources for "Secure Boot was on".

**7. How do you know your parsers are correct?**
Three independent checks. Our event-log decode matches `tpm2_eventlog`'s, event by event, on 7 logs. A separate parser written in pure Bash agrees with the Python one. And the firmware itself is an oracle: our Authenticode hash of each boot program equals the digest the firmware logged in PCR 4 on Gaurang's real laptop. Fuzz tests show the parsers never crash on corrupted input.

**8. What is replay, and why are PCRs 8 to 15 treated differently?**
Replay recomputes each PCR from the event log (`H(old || digest)` for each event) and compares with the TPM. PCRs 0 to 7 are filled only by firmware, so they must match exactly. PCRs 8 to 15 can be extended later by software (systemd, IMA, disk unlocking) that is not in the firmware's log; if systemd's measurement log is present we replay it too, otherwise we say "extended after boot, not checked" instead of falsely reporting a mismatch.

**9. Can malware fool bcic?**
Malware with kernel access on the checked machine could feed bcic false files. It cannot forge the TPM's PCR values or a TPM-signed quote, so the defence is to verify elsewhere: `bcic attest` makes the TPM sign PCRs 0 to 7 with a fresh nonce, and a second machine checks that the event log replays to exactly what the TPM signed. We list this limit ourselves (`docs/SAFETY.md`, threat model).

**10. How is bcic read-only, and how do you prove it?**
The code never writes firmware, the TPM or disk encryption. The collector, the only root code, runs inside a systemd sandbox that makes the whole file system, including the firmware variables, read-only except the output folder. We tested which properties achieve that on a real laptop, and the capture records the mount options it saw, so the report's `COL.READONLY` finding is evidence, not a promise.

**11. How does the predictor work, and how was it validated?**
It applies the update to a copy of the variables the way EDK2 does (skip the signature header, drop duplicates, append), rebuilds PCR 7's events, replays PCR 7, and re-judges every boot program with EDK2's approval order to see whether it still starts and which entry approves it. In the VM lab we applied the same updates for real and rebooted: all six scenarios matched the prediction, including the exact PCR 7 values.

**12. If one of two signatures on a dual-signed shim is revoked, does it still boot?**
Under EDK2's rules, no: a signature that chains to a certificate in dbx rejects the whole program, even if the other signature is valid. We predicted it and the VM confirmed it (`revoke-a-dual`, `revoke-b-dual`).

**13. What exactly does attestation prove, and what does it not?**
It proves the quote was signed by the key the checked machine presented, that it is fresh (our nonce), that it covers PCRs 0 to 7, and that the bundle's event log replays to exactly the signed PCR digest. It does not prove the key belongs to a genuine hardware TPM, because we do not chain it to the maker's endorsement certificate; `AT.KEY` says so.

**14. Why is the history tamper-evident but not tamper-proof?**
Each record contains the previous record's hash, so editing, deleting or reordering any record breaks the chain and `history verify` names where. But root can rebuild the whole chain consistently, and deleting only the newest record leaves a valid shorter chain. Anchoring the newest hash with a TPM quote would close that.

**15. Why identify certificates by fingerprint instead of name?**
Anyone can create a certificate called "Microsoft Corporation UEFI CA 2011". Only the real one has its exact bytes, so bcic compares SHA-256 fingerprints from the signed knowledge pack, and checks issuers cryptographically with the CA's public key.

**16. What is PKfail, and how does bcic detect it?**
Devices shipped with test Platform Keys ("DO NOT TRUST", "DO NOT SHIP") whose private keys leaked, so anyone could rewrite the key lists. bcic reads the PK certificate and reports `SB.PK.TEST` (red) if its subject or issuer carries those markers.

**17. What is SBAT, and why was it needed?**
After BootHole, revoking every vulnerable signed GRUB by hash would have overflowed dbx. SBAT gives each component a generation number; one line in `SbatLevelRT` revokes every older generation. bcic reports the level and checks it against the value measured at boot (W6).

**18. What did BlackLotus do, and what is the fix?**
It brought along an old, validly signed but vulnerable Windows boot manager and exploited it to bypass Secure Boot. The fix is to move Windows to boot managers signed by Windows UEFI CA 2023 and revoke Windows Production PCA 2011 in dbx (KB5025885). bcic's predictor has this as a scenario, and the VM confirmed its PCR 7 prediction.

**19. Why does NIST IR 8547 matter for booting?**
Every signature in today's boot chain is RSA or elliptic-curve, which a large quantum computer could forge. NIST's transition plan deprecates these after 2030 and disallows them after 2035. bcic lists every key and bank in use and maps it to those dates, so a machine's post-quantum gap is visible.

**20. Why Bash for the collector and Python for the analyser?**
The root code should be small, readable and dependency-free, so it is about 190 lines of Bash that only copies files and runs read-only commands. The analysis needs careful binary parsing, cryptography and tests, so it is Python without root.

**21. Why separate capture and analysis?**
Safety (analysis never needs root), testability (tests are just bundles), and teamwork (a bundle captured on one laptop is analysed on another). It also allows a boot-time service to capture automatically.

**22. Why not just use `tpm2_eventlog` and `mokutil`?**
They each show one source as raw data. bcic decodes, compares sources, explains the result in plain words, judges rollover readiness by fingerprint, and predicts updates. We do use `tpm2_eventlog` as a test oracle.

**23. What did you test on real hardware?**
Gaurang's Dell Inspiron 13 5310: PCRs 0 to 15 replay exactly, our Authenticode hashes equal the firmware's PCR 4 digests, the approving certificate is identified, the sandbox's read-only effect was verified, a pending kernel update was recognised, history and notification work. Mana's laptop (Secure Boot off) is the analysis and checking machine.

**24. How does Mudra know what to say for each mode?**
Every start is sorted into one of seven outcomes (secure, attention, not-ready, updated, off, problem, unreadable). Each mode has a line per outcome in `texts/en.yaml`, filled with this boot's numbers. The words are data, not code, so they can be edited without programming.

**25. What happens if the event log is corrupted or missing?**
The parser never crashes: it decodes what it can and reports the rest as a problem. A missing or unreadable log is a red `MB.LOG` finding, because without it nothing about the boot can be verified. Attestation without a log refuses to call the report verified.

**26. Why sign the knowledge pack?**
bcic's judgements depend on facts like fingerprints and dates. If they could be changed silently, bcic would give wrong answers confidently. The Ed25519 signature makes any change detectable, and lets the facts be updated without changing the program.

**27. Why model EDK2, and why OVMF?**
Most PC firmware is built from EDK2, and its code is public, so the approval rules can be read rather than guessed. OVMF is EDK2 for virtual machines, which lets us apply real updates and reboot safely as many times as needed.

**28. On Gaurang's latest capture the verdict is amber. Why?**
The kernel on disk was updated after the machine started, so the program on disk no longer matches what PCR 4 recorded (W4). bcic recognises that pattern as an update waiting for a restart, reports the outcome "updated", and checks that the firmware will accept the new kernel at the next start.

**29. What is in a bundle, privacy-wise?**
Event log, PCRs, firmware variables, TPM capabilities, boot programs, basic system facts, disk-encryption token lines, fwupd's report. Never serial numbers, system UUIDs, TPM endorsement certificates, MAC addresses or host names; `--redact` also removes boot entries, the boot ID, the kernel command line and other UUIDs.

**30. What would you do next?**
Chain the attestation key to the TPM maker's certificate; anchor the history with a TPM quote; model certificate-hash dbx entries and dbt in the predictor; validate the predictor on more real firmware; build W7 against package managers on Debian and Fedora; run the field study (H4) with ethics approval.

### 5.4 Limits, said before anyone asks

1. bcic runs on the machine it checks; kernel-level malware can feed it false data. Attestation narrows this, verifying from a separate machine closes it.
2. It sees only what firmware exposes through Linux, not the firmware image in the flash chip.
3. A log that replays correctly proves the log is genuine, not that what it records is good; that judgement comes from rules and known-good facts, which can be out of date (hence the signed, updatable knowledge pack).
4. Firmware differs between makers; every claim about firmware behaviour says which machines it was tested on. The predictor is "EDK2 model, validated on OVMF".
5. The attestation key is not chained to the TPM maker's certificate.
6. History is tamper-evident, not tamper-proof against root.
7. W7 (package manager) and H4 (field study) are designed, not built.

### 5.5 Numbers you can quote, and where they come from

| Number | Source |
| --- | --- |
| 360 tests passed, 1 skipped, in both test images | `python3 -m pytest -q`, 1 December 2026 |
| 6 of 6 lab scenarios as predicted; 4 exact PCR 7 values | [`vm/results.tsv`](../vm/results.tsv) |
| PCRs 0 to 15 replay exactly on real hardware; 156 events, 51 in PCRs 0 to 7 | Gaurang's capture, `MB.LOG` and `MB.REPLAY` |
| 48 finding ids, 110 wording entries | [`docs/FINDINGS.md`](FINDINGS.md), [`texts/en.yaml`](../texts/en.yaml) |
| About 5,000 lines of Python, 191 lines of Bash collector | `wc -l` on `lib/` |
| Analyse in about 0.7 s on an 18 MB capture | Measured on Mana's laptop, Arch container |
| Certificate dates | [`knowledge/microsoft-certs.json`](../knowledge/microsoft-certs.json) |

### 5.6 Sources

- TCG, *PC Client Platform Firmware Profile Specification*, Version 1.06 Revision 52 (2023). https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/
- TCG, *TPM 2.0 Library Specification*. https://trustedcomputinggroup.org/resource/tpm-library-specification/
- UEFI Forum, *Unified Extensible Firmware Interface Specification*, Release 2.11 (December 2024). https://uefi.org/specifications
- Microsoft, *Windows Secure Boot certificate expiration and CA updates* (KB5062710). https://support.microsoft.com/en-us/servicing/os/secure-boot/2025/06/windows-secure-boot-certificate-expiration-and-ca-updates
- Microsoft, *How to manage the Windows Boot Manager revocations for Secure Boot changes associated with CVE-2023-24932* (KB5025885). https://support.microsoft.com/help/5025885
- Eclypsium, *There's a Hole in the Boot* (BootHole), 29 July 2020. https://eclypsium.com/blog/theres-a-hole-in-the-boot/
- M. Smolár, ESET, *BlackLotus UEFI bootkit: Myth confirmed*, 1 March 2023. https://www.eset.com/blog/en/research/blacklotus-uefi-bootkit-myth-confirmed
- Binarly, *PKfail: Untrusted Platform Keys Undermine Secure Boot on UEFI Ecosystem*, 2024. https://www.binarly.io/blog/pkfail-untrusted-platform-keys-undermine-secure-boot-on-uefi-ecosystem
- rhboot/shim, *SBAT.md* (UEFI shim boot loader Secure Boot life-cycle improvements). https://github.com/rhboot/shim/blob/main/SBAT.md
- NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards* (final). https://csrc.nist.gov/pubs/ir/8547/final
- TianoCore, *EDK II*. https://github.com/tianocore/edk2
