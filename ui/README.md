# Interface (owner's part)

Static HTML, CSS and JavaScript in this folder. The same files run in two places: the desktop window (`bcic app`, pywebview) and the exported single-file report (`bcic report`). No network access, no CDN, no web fonts from the internet; everything ships in this folder.

## The data contract

- On load, read `window.BCIC_REPORT`. It is one object matching `schema/report.schema.json`.
- During development it will be missing: then `fetch('../schema/sample-report.json')`. Serve the repository root with `python3 -m http.server` and open `http://localhost:8000/ui/`, because browsers block `fetch` on `file://` pages.
- `schema/sample-report-red.json` is the same machine with a red finding, for designing the worst case.
- Never compute verdicts in JavaScript. Show what the report says; if a field is missing, hide that part.
- `window.pywebview.api.export_html()` and `open_bundle_folder()` exist only in the desktop window: check for `window.pywebview` before showing those buttons.
- Browser storage (remember Plain/Expert choice): wrap in try/catch, it can fail.

## What to show

| Area | Plain mode | Expert mode | Fields |
| --- | --- | --- | --- |
| Verdict | colour, title, one paragraph | adds the one-line summary | `verdict` |
| What to do | fix steps from non-green findings, most severe first | same, plus evidence | `findings[].fix`, `.evidence` |
| Findings | title and plain text, grouped by severity | id, category, expert text, evidence with sources, refs | `findings` |
| Rollover readiness | checklist of the seven certificates | adds stores and fingerprints | `readiness`, `inventory` |
| Cross-examination | "3 sources agree" per fact | each source's value and whether it was read at boot or now | `witnesses` |
| Boot chain | the programs that ran, in order | PCR, digest, approver, signers, on-disk status | `boot_chain` |
| PCRs | hidden | table: index, bank, actual, replayed, status | `pcrs` |
| Crypto-agility | one sentence | keys, algorithms, NIST dates | `agility` |
| History | "nothing changed" or what changed | chain status, record hashes, drift per PCR | `history` |
| What-if | "installing this update will..." | predicted PCR 7 per bank, approvals before and after, LUKS impact | `prediction` |

Severity colours must also carry a word or icon (green/amber/red is not readable for everyone). Plain mode must make sense to someone who has never heard of a TPM: every term is explained the first time it appears.
