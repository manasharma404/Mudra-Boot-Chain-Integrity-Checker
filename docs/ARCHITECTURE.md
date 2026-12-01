# bcic architecture

## The idea in one paragraph

Existing tools each answer one question from one source: `mokutil` reads variables, `tpm2_eventlog` decodes the log, fwupd scores the platform. bcic treats every security fact as a claim and asks **at least two independent witnesses** to confirm it: the firmware variable, the TPM-anchored event log, the kernel, the files on disk. Agreement is evidence; disagreement is the finding. Everything rests on our own spec-derived parsers, cross-checked against the existing tools and against the firmware itself.

## Layers

```
collector (Bash, root, read-only, runs in a systemd sandbox)
   -> bundle/          plain files + SHA256SUMS, format v1 below
analyser (Python, unprivileged, offline, bundle in -> report out)
   parsers  -> model  -> checks + witnesses -> findings
   modules: agility (H6) | history (H2) | predictor (H1) | fleet | attest-lite
views (render findings only)
   plain | expert | json | html report | app (pywebview) | notification
```

Rules: analysis never touches the live system; views never compute; every check returns `Finding` objects.

## Bundle format v1

A directory, or a `.tar.gz` of one. `tools/quick-capture.sh` is the reference implementation; `lib/collect/collect.sh` ports it.

| Path | Content | Source |
| --- | --- | --- |
| `manifest.json` | `format: "bcic-bundle"`, `version: 1`, `created_utc`, `tool`, `boot_id`, `kernel`, `redacted`, `efi`, `tpm` | collector |
| `SHA256SUMS` | sha256sum format, every other file | collector |
| `errors.txt` | one line per source that failed: path, reason | collector |
| `eventlog/binary_bios_measurements` | firmware event log, raw | `/sys/kernel/security/tpm0/` |
| `eventlog/tpm2-measure.log` | systemd's userspace measurement log (CEL-JSON), if present | `/run/log/systemd/` |
| `pcrs/<bank>.txt` | lines `INDEX HEX`, PCRs 0-23 | `/sys/class/tpm/tpm0/pcr-<bank>/`, else `tpm2_pcrread` |
| `pcrs/tpm2_pcrread.txt` | raw tool output, only if sysfs was missing | `tpm2_pcrread` |
| `efivars/<Name>-<GUID>` | raw efivarfs files, 4-byte attribute header kept | `/sys/firmware/efi/efivars/` |
| `efivars/space.txt` | `stat -f` of efivarfs: block size, total, free | |
| `tpm/getcap-*.txt` | `algorithms`, `pcrs`, `properties-fixed` (never EK certificates) | `tpm2_getcap` |
| `esp/files.tsv` | `path<TAB>size<TAB>sha256` for every PE file on the ESP | |
| `esp/files/<path>` | copies of those PE files (cap 128 MB each, 256 MB total) | |
| `system/*` | `os-release`, `uname.txt`, `cmdline.txt` (dropped with `--redact`), `dmi.txt` (vendor, product, BIOS vendor/version/date only), `kernel-sb.txt` (kernel log lines about Secure Boot), `lockdown.txt`, `mokutil-sb-state.txt`, `bootctl-status.txt`, `lsblk.txt` | |
| `luks/<dev>.tokens.txt` | token lines of `cryptsetup luksDump` only (type, `tpm2-hash-pcrs`, `tpm2-pcr-bank`, `tpm2-pubkey-pcrs`, `tpm2-pin`, `Keyslot`) | |
| `fwupd/*.json` | `security --json`, `get-devices --json` (read-only commands only) | `fwupdmgr` |

Variables copied: `SecureBoot SetupMode AuditMode DeployedMode PK KEK db dbx dbt dbr PKDefault KEKDefault dbDefault dbxDefault MokListRT MokListXRT MokListTrustedRT SbatLevelRT BootCurrent BootOrder Boot#### LoaderInfo StubInfo`. With `--redact`, `Boot####` and `LoaderDevicePartUUID` are skipped. Never copied: serial numbers, `product_uuid`, EK certificates, MAC addresses, hostnames.

Capture runs inside a transient systemd sandbox: `systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p ReadWritePaths=<out> -p PrivateNetwork=yes -p NoNewPrivileges=yes -- collect.sh <out>`. The sandbox must make `/sys/firmware/efi/efivars` read-only for the collector. **Verify, do not assume:** `ProtectKernelTunables=yes` alone did **not** do it on the teammate's Arch laptop (30 November 2026: `rw`), while the full set above did (`ro`). Check with exactly the properties bcic uses: `sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p PrivateNetwork=yes -p NoNewPrivileges=yes findmnt -no OPTIONS /sys/firmware/efi/efivars` must start with `ro`. The collector also records what it saw in `system/efivars-mount.txt`, and the report shows it as the `COL.READONLY` finding: the evidence comes from the capture itself. This turns "bcic only reads" from a promise into an operating-system guarantee.

## Parsers (ours, spec-derived; existing tools are only cross-checks)

Every parser takes `bytes`, bounds-checks every length and offset, and returns data plus a list of problems; it never raises on malformed input.

**Event log** (`parsers/eventlog.py`). Source: TCG PC Client Platform Firmware Profile spec.
- The first event is always the SHA-1 format: `PCRIndex u32, EventType u32, Digest[20], EventSize u32, Event`. If it is `EV_NO_ACTION` (3) and its data starts with `Spec ID Event03\0`, the log is crypto-agile: read the algorithm table (`algId u16`, `digestSize u16`) from it, then parse `TCG_PCR_EVENT2`: `PCRIndex u32, EventType u32, count u32, count x (algId u16, digest[size from the table]), EventSize u32, Event`. Otherwise parse the whole log in the SHA-1 format.
- Digest sizes always come from the SpecID table, never from constants, so unknown algorithms still parse.
- Event types (TCG): `EV_POST_CODE 0x1, EV_NO_ACTION 0x3, EV_SEPARATOR 0x4, EV_ACTION 0x5, EV_EVENT_TAG 0x6, EV_S_CRTM_CONTENTS 0x7, EV_S_CRTM_VERSION 0x8, EV_CPU_MICROCODE 0x9, EV_PLATFORM_CONFIG_FLAGS 0xa, EV_TABLE_OF_DEVICES 0xb, EV_COMPACT_HASH 0xc, EV_IPL 0xd, EV_IPL_PARTITION_DATA 0xe, EV_NONHOST_CODE 0xf, EV_NONHOST_CONFIG 0x10, EV_NONHOST_INFO 0x11, EV_OMIT_BOOT_DEVICE_EVENTS 0x12`; UEFI ones are `0x80000000 +`: `VARIABLE_DRIVER_CONFIG 1, VARIABLE_BOOT 2, BOOT_SERVICES_APPLICATION 3, BOOT_SERVICES_DRIVER 4, RUNTIME_SERVICES_DRIVER 5, GPT_EVENT 6, ACTION 7, PLATFORM_FIRMWARE_BLOB 8, HANDOFF_TABLES 9, PLATFORM_FIRMWARE_BLOB2 0xa, HANDOFF_TABLES2 0xb, VARIABLE_BOOT2 0xc, HCRTM_EVENT 0x10, VARIABLE_AUTHORITY 0xe0`.
- Decode event data for: `UEFI_VARIABLE_DATA` (`VariableName GUID[16], UnicodeNameLength u64, VariableDataLength u64, UnicodeName UTF-16LE, VariableData`), `UEFI_IMAGE_LOAD_EVENT` (`ImageLocationInMemory u64, ImageLengthInMemory u64, ImageLinkTimeAddress u64, LengthOfDevicePath u64, DevicePath`), separators, action strings, `EV_IPL` strings, and the `StartupLocality\0` `EV_NO_ACTION` event (one byte: locality).
- Device paths: parse the nodes (`Type u8, SubType u8, Length u16`); decode at least Hard Drive (4/1) and File Path (4/4, UTF-16LE); end node 0x7F/0xFF.
- Stop at the end of the data; trailing bytes that cannot form an event become an `info` problem, not an exception.
- Differential test: for each fixture, our decode must match `fixtures/eventlog/golden/*.yaml` (made by `tpm2_eventlog`) event by event: PCR, type, every digest, and the `pcrs:` replay table at the end of each golden file.

**Replay** (`replay.py`). For each bank in the log: PCRs start at zeros, except PCR 0, whose last byte is the locality from a `StartupLocality` event (for example `00..03`). For each event that is not `EV_NO_ACTION`: `pcr = H(pcr || digest)`. Compare with `pcrs/<bank>.txt`. PCRs 0-7 must match. PCRs 8-15 may also be extended later by things outside the firmware log (systemd phases in PCR 11, `systemd-cryptsetup` in PCR 15, IMA in PCR 10): if `eventlog/tpm2-measure.log` exists, replay its records on top before comparing; otherwise mark those PCRs "extended after boot, not checked" rather than "mismatch".

**Variables and signature lists** (`parsers/efivar.py`, `parsers/esl.py`). efivarfs files start with a 4-byte little-endian attribute word, then the data. An `EFI_SIGNATURE_LIST` is `SignatureType GUID[16], SignatureListSize u32, SignatureHeaderSize u32, SignatureSize u32, header[SignatureHeaderSize], entries`, each entry `SignatureOwner GUID[16] + data[SignatureSize - 16]`. Validate: list size >= 28 + header size, `(list size - 28 - header size) % SignatureSize == 0`, `SignatureSize >= 16`, nothing past the buffer. GUIDs are stored little-endian in the first three fields (`uuid.UUID(bytes_le=...)`).

Verified GUIDs (checked against virt-firmware's table and our fixtures):

| GUID | Meaning |
| --- | --- |
| `8be4df61-93ca-11d2-aa0d-00e098032b8c` | EFI global variables: SecureBoot, SetupMode, PK, KEK, Boot#### |
| `d719b2cb-3d3a-4596-a3bc-dad00e67656f` | Image security database: db, dbx, dbt, dbr |
| `605dab50-e046-4300-abb6-3dd810dd8b23` | shim: MokListRT, SbatLevelRT, and the "Shim" authority |
| `4a67b082-0a4c-41cf-b6c7-440b29bb8c4f` | systemd-boot: LoaderInfo and friends |
| `a5c059a1-94e4-4aa7-87b5-ab155c2bf072` | signature type X.509 certificate |
| `c1c41626-504c-4092-aca9-41f936934328` | signature type SHA-256 hash |
| `4aafd29d-68df-49ee-8aa9-347d375665a7` | PKCS#7 certificate type, inside `EFI_VARIABLE_AUTHENTICATION_2` |
| `77fa9abd-0359-4d32-bd60-28f4e78f784b` | owner: Microsoft |

Other signature types (SHA-1, RSA-2048, X509_SHA256, SHA-384, SHA-512): take their GUIDs from the UEFI specification and add a test for each; until then report them as "other type" with the raw GUID. Never guess a GUID.

**Certificates** (`certs.py`): `cryptography` for X.509 (subject, issuer, serial, validity, key type and size, signature algorithm, SHA-1 and SHA-256 fingerprints). Identify Microsoft certificates by SHA-256 fingerprint from `knowledge/microsoft-certs.json`, never by name alone. Flag test Platform Keys by the markers in the same file.

**PE / Authenticode** (`parsers/pe.py`). Source: Microsoft's "Windows Authenticode Portable Executable Signature Format" and the PE format documentation. Hash: bytes from 0 to the optional-header checksum; skip the 4-byte checksum; continue to the Certificate Table data-directory entry (index 4); skip its 8 bytes; continue to `SizeOfHeaders`; then each section with raw data, sorted by `PointerToRawData`; then any bytes after the last section up to `file size - certificate table size`. PE32 (`0x10b`) and PE32+ (`0x20b`) place the data directories at different offsets; images with fewer than five directories have no certificate entry. Also parse the certificate table: a sequence of `WIN_CERTIFICATE` (`dwLength u32, wRevision u16, wCertificateType u16, bCertificate`), each 8-byte aligned; type `0x0002` holds PKCS#7 SignedData. A file may carry several signatures (that is how shims are dual-signed); report every signer and its issuer.
- The firmware is our oracle: for every boot program whose file is unchanged since boot, our hash must equal the digest the firmware logged in PCR 4. A test asserts this on every capture in `captures/`.

**SBAT** (`parsers/sbat.py`): `SbatLevelRT` and a PE's `.sbat` section are CSV text; the first line of `SbatLevelRT` is `sbat,1,<date-version>`.

**Minimal DER reader** (`parsers/der.py`, only if needed for Authenticode): tag, length, value walker, enough to find the signer certificates and the `SpcIndirectDataContent` digest. Stretch: compare that digest with our Authenticode hash.

## Findings

Dataclass, JSON per `schema/report.schema.json`:

```
id         stable dotted id, e.g. RO.KEK2023 (catalogue: docs/FINDINGS.md)
severity   green | amber | red | info
category   secureboot | rollover | measured | witness | encryption | agility | history | prediction | collection
title      short, plain
plain      what it means, for anyone (from texts/en.yaml)
expert     exact facts: values, PCRs, offsets, fingerprints
fix        list of steps; empty when green
evidence   list of {label, value, source}: the bytes behind the claim
witnesses  ids of witnesses involved
refs       spec sections or URLs
```

Overall verdict: worst non-info severity. Exit codes: 0 green, 1 amber, 2 red, 3 could not analyse.

## Witnesses (the core idea)

| Id | Fact | Witness A | Witness B | Witness C | Disagreement means |
| --- | --- | --- | --- | --- | --- |
| W1 | Secure Boot was on at boot | `SecureBoot` variable now | `SecureBoot` value measured into PCR 7 at boot | kernel log at boot (`secureboot: Secure boot enabled`) | variable changed, log forged, or firmware bug: red if B and C disagree |
| W2 | PK, KEK, db, dbx are what booted | variable files now | the bytes measured into PCR 7 (`UEFI_VARIABLE_DATA`) | | changed since boot: the next boot's PCR 7 will differ (feeds H1) |
| W3 | the event log is genuine | replay of the log | PCR values read from the TPM | | log incomplete or tampered: red for PCRs 0-7 |
| W4 | the boot programs on disk booted | our Authenticode hash of each ESP file | PCR 4 digest for that file's device path | | file replaced since boot (update or tampering) |
| W5 | the MOK list | `MokListRT` now | measured `MokList` (PCR 14) | | changed since boot |
| W6 | the SBAT level | `SbatLevelRT` now | measured `SbatLevel` authority event (PCR 7) | | changed since boot |
| W7 | boot files match the package | package manager verification | file hashes | | modified outside the package manager (designed; weak on Arch, where ESP files are copies) |
| W8 | overall posture | bcic findings | fwupd HSI attributes | | one of us is wrong: show both |

W2 detail: compare the measured `VariableData` with the variable file minus its 4-byte header, byte for byte. Also check the logged digest equals `H(UEFI_VARIABLE_DATA)`; if instead it equals `H(VariableData)` alone, report the firmware quirk as `info`. If a variable is absent, firmware measures it with zero-length data.

## Modules

**H6 crypto-agility.** Active PCR banks (from `tpm/getcap-pcrs.txt` and the log's algorithm table); algorithms the TPM supports; key type and size and signature hash of every PK, KEK and db certificate; expiry of each; mapping to NIST IR 8547 (initial public draft, Nov 2024): 112-bit-security algorithms such as RSA-2048 deprecated after 2030, quantum-vulnerable RSA and ECC disallowed after 2035. Check the document's current status before quoting it. Report what would have to change, layer by layer, for post-quantum boot.

**H2 drift explainer + tamper-evident history.** Store each boot's record in `/var/lib/bcic/history/` (system) or `~/.local/share/bcic/history/` (manual): `{seq, boot_id, captured_utc, report_sha256, eventlog_sha256, pcrs, prev, hash}` where `hash = sha256(canonical JSON of the record without hash)` and `prev` is the previous record's hash. `bcic history verify` recomputes the chain; any edit, deletion or reordering breaks it. Honest limit: root can rewrite the whole chain; anchoring the head with a TPM quote (H3-lite, its `resetCount` changes every boot) is the stretch fix. `bcic history diff A B` aligns the two logs per PCR by (type, decoded description) and explains each change with a rule table: PCR 0 firmware blob or CRTM version changed = firmware updated; PCR 1 `BootOrder`/`Boot####` = boot menu changed; PCR 4 application digest = bootloader or kernel updated; PCR 7 `db`/`dbx` = Secure Boot database updated; PCR 7 authority = a different certificate approved the boot; PCR 8/9 = GRUB commands or files changed; PCR 14 = MOK changed. Unknown changes are listed, never hidden.

**H1 rollover impact predictor.** `bcic predict BUNDLE --update FILE` or `--scenario add-2023|revoke-uefi-2011|dbx FILE`.
1. Parse the update: if it starts with an `EFI_VARIABLE_AUTHENTICATION_2` header (`EFI_TIME[16]`, then `WIN_CERTIFICATE_UEFI_GUID`: `dwLength u32, wRevision u16, wCertificateType u16, CertType GUID` = PKCS#7, then the PKCS#7 blob, `dwLength` bytes from the start of the `WIN_CERTIFICATE`), skip it; the rest is an ESL.
2. Apply it as an append write with EDK2's de-duplication (signatures already present in the same type are dropped), giving the new variable content.
3. Rebuild that variable's PCR 7 event and replay PCR 7 for every bank: predicted PCR 7.
4. Re-run approval the way EDK2's `DxeImageVerificationLib` does it (read that source before coding this step): every signature in the image's certificate table is checked against dbx, and a hit on any of them rejects the whole image; the first signature, in table order, that verifies against a db certificate approves it, and that db entry is what gets logged as the authority event. So if the approver changes, PCR 7 changes too. If nothing approves the image, the machine would not boot: red.
   - Consequence to test, not assume: under this logic, putting UEFI CA 2011 into dbx would reject a dual-signed shim even though its 2023 signature is valid. Run `--scenario revoke-uefi-2011` in the VM with a dual-signed shim. Whichever way it goes, the result is worth reporting.
5. Consequences: every LUKS token bound to PCR 7 (from `luks/`) fails once on the next boot; say so with the recovery-key step. Same for any `systemd-pcrlock` policy.
6. Ground truth: in the VM (`vm/`), apply the same update for real, reboot, read PCR 7, and compare with the prediction. A test records predicted vs actual for each scenario; this table is a headline result.

Label predictions "EDK2 model, validated on OVMF"; real firmware may differ, and the report says which machines it was tested on.

**Fleet table.** `bcic fleet *.json`: one row per machine, one column per readiness item and witness.

**Attest-lite (H3, built: `lib/bcic/attest.py`).** The checking machine makes a nonce (`bcic attest challenge`). The checked machine (`sudo bcic attest quote`) captures a bundle, then `tpm2_createek` and `tpm2_createak` make transient keys and `tpm2_quote` signs PCRs 0-7 of one bank with the nonce; transient objects are flushed, nothing persistent is ever created. The checking machine (`bcic attest verify`) checks with bcic's own code: the RSASSA SHA-256 signature over TPMS_ATTEST with the AK's public key, the nonce in `extraData`, the PCR selection, and that the bundle's event log replays to the quoted `pcrDigest`; `tpm2_checkquote` is a cross-check. Findings `AT.QUOTE`, `AT.REPLAY`, `AT.KEY`; witness W9. Limit: the AK is not chained to the TPM maker's EK certificate (no credential activation), so a fully emulated TPM is not ruled out. Tested against swtpm in CI.

## App, report and notifier

- `ui/` is static HTML, CSS and JS with no network access. It reads `window.BCIC_REPORT` (an object matching the schema). During development, if that is missing, it loads `schema/sample-report.json`.
- `bcic app` opens a pywebview window on `ui/index.html` and injects the report; the JS API offers `export_html()` and `open_bundle_folder()`.
- `bcic report` writes one self-contained HTML file: `ui/` with CSS, JS and the report inlined.
- `bcic notify`: `notify-send --app-name=bcic --action=open="Open report" "<verdict title>" "<n> things need attention"`; if it prints `open`, start `bcic app`. Started at login by `packaging/autostart/bcic-notify.desktop`.
- `packaging/systemd/bcic-collect.service`: `Type=oneshot`, root, runs capture to `/var/lib/bcic/boots/%b` with `--redact`, then analyse to `/var/lib/bcic/reports/%b.json` (mode 0644). Hardening: `ProtectKernelTunables=yes ProtectSystem=strict ReadWritePaths=/var/lib/bcic PrivateNetwork=yes NoNewPrivileges=yes ProtectHome=yes PrivateTmp=yes`. `WantedBy=multi-user.target`.

## Repository layout

```
bin/bcic                      bash wrapper: PYTHONPATH=lib exec python3 -m bcic "$@"
lib/collect/collect.sh        the only root code
lib/bcic/{cli,bundle,model,findings,replay,certs,witness,history,predict,agility,fleet,app}.py
lib/bcic/parsers/{eventlog,esl,efivar,pe,der,sbat,devicepath}.py
lib/bcic/checks/{secureboot,rollover,measured,encryption,esp}.py
lib/bcic/views/{plain,expert,json,html}.py
texts/en.yaml                 owner-edited wording, keyed by finding id
ui/                           owner's interface
knowledge/ schema/ fixtures/ captures/ prototypes/ vm/ tools/
packaging/{systemd,autostart,arch}/
tests/                        test_*.py (pytest), *.bats
```

## Conventions

Python 3.11+, type hints, dataclasses, no global state. Every external command gets a timeout and its failure goes to `errors.txt` or an `info` finding. No network access at runtime. Hex is lowercase in JSON. Times are UTC ISO 8601. Small commits, one feature each, tests first where a fixture exists.
