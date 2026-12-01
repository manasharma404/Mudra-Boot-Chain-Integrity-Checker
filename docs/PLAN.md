# Two-day plan

Deadline: final evaluation, Wednesday 2 December 2026. Times are IST. The plan front-loads the MVP: whatever gets cut later, a complete product exists from Tuesday morning.

## Roles

- **Owner** (this laptop): makes the calls, owns `ui/` and the wording in `texts/en.yaml`, runs the VMs.
- **Teammate** (Secure Boot laptop): captures, tests every build, files bugs with the template in `docs/TESTING.md`. Pulls from the shared repository.

Share the code through a private GitHub repository so the teammate can `git pull` every build.

## Blocks

| Block | When | Built in this block | Owner | Teammate | Done when |
| --- | --- | --- | --- | --- | --- |
| B0 Setup | Mon 14:30-15:30 | Skeleton, `bin/bcic`, test tooling, fixture smoke tests | Install, push repo, start the interface on `schema/sample-report.json`, **start downloading a Fedora or Ubuntu live ISO for the VMs** | Install packages, run `tools/quick-capture.sh`, send the tarball, find the disk recovery key | Tests run; a real capture is in `captures/` |
| B1 Core | Mon 15:30-21:00 | Event-log parser and replay, signature lists, certificates, bundle loader, findings, `texts/en.yaml`, plain/expert/JSON views | Verdict screen, findings list, Plain/Expert switch | Run `bin/bcic analyse` on their capture after every push | Replay matches every fixture and the real capture |
| B2 MVP | Mon 21:00-Tue 01:00 | Readiness rules, approving certificate, dbx, SBAT, NVRAM, LUKS tokens, witnesses W1-W3, W5, W6, collector with sandbox | Readiness checklist, witness panel | `sudo bin/bcic capture`, compare with `mokutil` and `tpm2_eventlog`, file bugs | **Checkpoint MVP**: the four approved objectives work on the real laptop. Tag `cp-mvp` |
| Sleep | Tue 01:00-06:00 | | | | |
| B3 App | Tue 06:00-10:00 | App window, HTML report, notifier, systemd units, autostart | Final interface, wording pass | Install the units, reboot once, confirm the notification | **Checkpoint demo**: end to end on the real laptop. Tag `cp-demo` |
| B4 H6, W4, fuzz | Tue 10:00-13:00 | Crypto-agility report, Authenticode hashing and W4, fuzz tests for every parser | Agility screen | New capture including ESP files | Our hash equals the firmware's PCR 4 digest on the real laptop |
| B5 H2 | Tue 13:00-17:00 | History chain, `history verify`, drift explainer | Timeline screen | Two captures across a reboot (and a kernel update, if one is available) | A real change is explained; editing a record makes `verify` fail |
| B6 H1 | Tue 17:00-22:00 | Predictor; VM ground-truth runs | What-if screen; runs the VMs | Regression run | Prediction matches the VM's actual PCR 7 in at least two scenarios |
| B7 Ship | Tue 22:00-Wed 03:00 | `vm/` objective-4 table, PKGBUILD, README, demo runbook | Rehearses the demo | Final regression | Packaged, rehearsed, tag `v1.0` |
| B8 H3 and gaps | Wed | Attestation (H3-lite), preflight, help export, signed knowledge pack, man page, .deb and .rpm | Final interface pass | Final run-through | Every scope item built or listed as not built |

## Cut lines

- MVP not at checkpoint by Tue 06:00: drop H1 and H2; B3 to B6 finish the MVP and the app, then H6 only.
- Demo checkpoint later than Tue 12:00: drop fuzzing and W4; keep H6 and H2.
- H1 not validated in the VM by Tue 22:00: present the PCR 7 prediction for one scenario with its VM result, or drop H1.
- Never cut: the safety rules, tests on fixtures, the threat-model slide.

## Working rules

- Commit after every passing feature. Tag checkpoints.
- Every bug from the teammate becomes a failing test before it is fixed.
- Before the viva, both of us can explain every part of the code: the evaluation is the demo and the viva.

## Demo script (8 minutes)

The full runbook, with exact commands and an "if this breaks" table, is `docs/DEMO.md`.

1. Plain view on the teammate's laptop: one verdict, what it means, what to do.
2. Expert view: the replay table, then the witness panel; explain why two sources beat one.
3. "What if we install the 2023 update?": predicted PCR 7, the LUKS warning, then the VM where the update was really applied and PCR 7 matched.
4. History: edit one record, run `history verify`, watch it fail.
5. Safety: the collector's view of `/sys` is mounted read-only (show the `findmnt` line). State the threat model's limits before anyone asks.
