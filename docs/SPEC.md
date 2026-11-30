# bcic product spec

## One line

Verify how this Linux machine booted, explain it in plain words and in full detail, predict what the next Secure Boot change will do, and keep a tamper-evident record of every boot.

## Users

| User | Question | bcic answers with |
| --- | --- | --- |
| Everyday Linux user | Is my boot secure? Will next year's installer boot? Why did my disk ask for its recovery key? | Plain view: one verdict, what it means, what to do |
| Dual-boot user | Will this firmware update break BitLocker or my TPM-unlocked disk? | Predictor and preflight |
| Lab administrator | Which machines lack the 2023 certificates? | JSON reports and the fleet table |
| Researcher or auditor | Does the log match the TPM? Which certificate approved this boot? | Expert view: events, replay, witnesses, certificates |

## Commands

| Command | Root? | What it does |
| --- | --- | --- |
| `bcic check [--plain\|--expert\|--json]` | yes (capture) | Capture to a temporary bundle, analyse it, print the result |
| `bcic capture -o DIR [--redact]` | yes | Copy the read-only evidence into a bundle (format in ARCHITECTURE.md) |
| `bcic analyse BUNDLE [--plain\|--expert\|--json] [-o FILE]` | no | Analyse a bundle or a quick-capture tarball |
| `bcic report BUNDLE -o FILE.html` | no | Single-file HTML report: the app's interface with the data inlined |
| `bcic app [REPORT.json]` | no | Desktop window; defaults to the latest boot's report |
| `bcic notify` | no | Desktop notification with the latest verdict; "Open report" starts the app |
| `bcic history list\|diff\|verify` | no | Per-boot history, event-level differences, hash-chain verification |
| `bcic predict BUNDLE --scenario NAME\|--update FILE` | no | Predict PCR 7, start-up and disk unlocking if an update were installed |
| `bcic fleet REPORT...` | no | One table across many machines' reports |

Exit codes: 0 green, 1 amber, 2 red, 3 could not analyse. `--json` output validates against `schema/report.schema.json`.

## Severity

- **green**: fine as it is.
- **amber**: works today, needs attention (for example, the 2023 certificates are missing).
- **red**: something is wrong now (the log does not match the TPM, a test Platform Key, Setup Mode left on).
- **info**: a fact worth knowing, no action.

The overall verdict is the worst severity among non-info findings.

## Features, in build order (cut from the bottom)

1. **MVP**: capture, own event-log parser, PCR replay for every bank, Secure Boot state, certificate inventory for PK, KEK, db, dbx and MOK, rollover readiness, approving certificate, dbx and SBAT freshness, fixes for every non-green finding, plain, expert and JSON views. Meets the four approved objectives.
2. **Witnesses W1 to W3 and W6**: cross-examine independent sources (ARCHITECTURE.md). This is the project's distinctive idea.
3. **App**: pywebview window, HTML report, login notification, hardened systemd units.
4. **H6 crypto-agility report**: algorithms, PCR banks in use, TPM algorithm support, NIST 2030 and 2035 dates.
5. **W4**: the boot programs on the ESP against what PCR 4 measured (Authenticode digest).
6. **H2 drift explainer** with a hash-chained, tamper-evident history.
7. **H1 rollover impact predictor**: PCR 7 before an update, TPM-sealed disk impact, future-shim bootability.
8. **H5-lite fleet table**: many reports, one view (VM states plus the two laptops).
9. **H3-lite attestation**: TPM quote over PCRs 0 to 7, checked on the second laptop. Transient keys only; stretch goal.
10. **H4 field study**: not built in two days. Designed in the scope doc; needs ethics approval.

## Not goals

No writes to firmware, the TPM or disk encryption. No network access at runtime. No Windows support. No automatic remediation: fixes are instructions the user chooses to follow.
