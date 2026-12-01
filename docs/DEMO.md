# Demo runbook (8 minutes)

The demo runs on recorded evidence: the teammate's real laptop (three captured starts) and the lab VMs on real OVMF firmware. Nothing in it needs root or touches the presenting machine's firmware.

Commands are for a Linux terminal in the repository. On Windows, open that terminal inside the lab image first:

```
docker run --rm -it -v "${PWD}:/src" -w /src bcic-vm bash
```

## Before the day

1. Tests pass: `python3 -m pytest -q` and `bats tests/`.
2. Lab results are current: `bash vm/ground-truth.sh` (about 15 minutes in Docker; see `docs/TESTING.md`). Check that `vm/results.tsv` says yes or `-` in every "right" column.
3. Build the demo pages: `bash tools/demo-prep.sh`. It ends with "Ready" and lists `demo/`; step 3c must say "predicted = actual".
4. Open every page in `demo/` once in the browser you will present with, and press each key (History, Plain, Verdict, Expert, What-if).
5. Rehearse steps 1 to 5 once end to end with both laptops.

## Start order on the day

1. Browser tabs, in order: `demo/1-teammate.html`, `demo/3a-whatif-teammate.html`, `demo/3b-whatif-luks-sample.html`, `demo/3c-whatif-lab.html`.
2. A terminal in the repository, font large enough for the room.
3. `vm/results.tsv` open in a viewer that shows tabs as columns (a spreadsheet works).

## The script

### 1. Plain view (1 minute)

Tab `1-teammate.html`, key **Plain**.

Say: this is a real laptop, a Dell with Arch Linux and Secure Boot on. One verdict, what it means, what to do. Amber here, and for a real reason: the kernel on disk was updated after this start and is waiting for a restart.

Same in the terminal:

```
bin/bcic analyse captures/teammate-after-reboot-20261130T164105Z --plain
```

### 2. Expert view and witnesses (2 minutes)

Key **Expert**: the replay table, then the witness panel.

Say: every claim is checked by two independent sources. The firmware wrote a log of everything it started; replaying that log must give exactly the values the TPM holds (W3), and it does for PCRs 0 to 15. Our own hash of each boot program equals the digest the firmware logged (W4). When two witnesses disagree, that disagreement is the finding: W4 is amber because the kernel file no longer matches what started.

```
bin/bcic analyse captures/teammate-after-reboot-20261130T164105Z --expert | less
```

### 3. What if we install the update? (2 minutes)

Tab `3a-whatif-teammate.html`: revoking UEFI CA 2011 on this laptop. Say: it would still start, because its boot programs are signed with the owner's own key; the built-in Dell program always runs; PCR 7 would change.

Tab `3b-whatif-luks-sample.html`. Say: this is a sample machine built from the test fixtures, not a real one, with a disk that unlocks with the TPM. The update changes PCR 7, so bcic warns to have the recovery key ready first.

Tab `3c-whatif-lab.html`, then the terminal. Say: a prediction is only worth something if it is checked. In a VM on real OVMF firmware we installed the update for real and started again.

```
cat demo/3c-lab-predicted-pcr7.txt demo/3c-lab-actual-pcr7.txt
```

The two lines are identical. Then `vm/results.tsv`: every prediction right, including two images signed twice that the firmware refused once either signing certificate was revoked, as predicted.

### 4. History: tamper-evident (1.5 minutes)

```
bin/bcic history --dir demo/history list
bin/bcic history --dir demo/history verify
cp -r demo/history demo/history-clean
sed -i 's/"captured_utc": "2026-11-30/"captured_utc": "2026-11-29/' demo/history/000002.json
bin/bcic history --dir demo/history verify
```

Say: each start is a record that holds the hash of the one before. Change one date in the middle and `verify` names the record that was edited. Honest limit: someone with root can rewrite the whole chain; anchoring it in the TPM is the designed next step.

Put it back: `rm -rf demo/history && mv demo/history-clean demo/history`.

### 4b. Proof from a second machine (1.5 minutes, both laptops)

On the owner's laptop: `bin/bcic attest challenge` (prints a nonce, writes `nonce.txt`).
On the teammate's laptop: `sudo bin/bcic attest quote --nonce <that nonce> -o quote`, then send the `quote` folder over.
On the owner's laptop: `bin/bcic attest verify quote --nonce nonce.txt --html -o attest.html` and open it: Expert view, witness W9.

Say: the report no longer relies on the checked machine telling the truth. Its TPM signed PCRs 0 to 7 together with our fresh number, and the event log replays to exactly what it signed. Then edit one byte of `quote/bundle/eventlog/binary_bios_measurements` with a copy and verify again: W9 turns red. Limit, said plainly: the signing key is not yet tied to the TPM maker's certificate.

### 5. Safety and limits (1.5 minutes)

```
cat demo/5-efivars-mount.txt demo/5-sandbox.txt
```

Say: while capturing, the operating system itself mounted the firmware variables read-only (`ro`), inside a systemd sandbox; bcic records this, and the report shows it as `COL.READONLY`. bcic cannot change firmware even by mistake.

On a Linux laptop the same check can run live:

```
sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p PrivateNetwork=yes -p NoNewPrivileges=yes findmnt -no OPTIONS /sys/firmware/efi/efivars
```

It must start with `ro`.

Then the limits, before anyone asks: bcic runs on the machine it checks, so kernel malware could lie to it; it sees only what firmware exposes to Linux; a genuine log is not the same as a good one; firmware makers differ, and every firmware claim says where it was tested.

## If this breaks

| What happens | Do this |
| --- | --- |
| A `bin/bcic` command fails | Show the same thing from the prebuilt page in `demo/` (they need nothing running) |
| A page opens black or without the glow | Reload it; if it persists, add `?report-only` to the address |
| Docker will not start on Windows | Present from the pages in `demo/` |
| Someone asks for the VM evidence | `vm/work/runs/*/serial.log` (the firmware's own messages) and the bundles next to them |
| The history edit does not fail `verify` | Check the `sed` changed the file (`grep captured_utc demo/history/000002.json`), then rerun `bash tools/demo-prep.sh` |
| Anything else | Say what happened, then show the prebuilt page for that step |
