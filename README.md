# bcic: Boot Chain Integrity Checker

A Linux tool that checks how a machine booted, explains the result twice (plain words for everyone, full detail for experts), predicts what the next Secure Boot update will do, and keeps a tamper-evident record of every boot. It only ever reads.


## Start (about 15 minutes)

2. Install the build tools (Arch):
   `sudo pacman -S --needed git python python-cryptography python-yaml python-pytest python-hypothesis python-jsonschema python-pywebview python-gobject webkit2gtk-4.1 bats shellcheck tpm2-tools mokutil efitools sbsigntools openssl libnotify`
   For the VMs later: `qemu-full edk2-ovmf swtpm virt-firmware`.
3. Make this folder a private GitHub repository and push it, so your teammate can `git pull` every build:
   `git init && git add -A && git commit -m "Kickoff kit"`.
6. Start the interface from `ui/README.md`, against `schema/sample-report.json`.
7. Start downloading a Fedora or Ubuntu live ISO for the VM experiments.



## What is in here

| Path | What it is |
| --- | --- |
| `docs/SAFETY.md` | Read-only rules, privacy rules, the threat model |
| `docs/SPEC.md` | Commands, severities, features in build order |
| `docs/ARCHITECTURE.md` | Layers, bundle format, parsers, witnesses, history, predictor, app |
| `docs/FINDINGS.md` | Every finding id and its severity rule |
| `docs/PLAN.md` | The two-day plan: blocks, roles, checkpoints, cut lines, demo script |
| `docs/PROMPTS.md` | The prompt for each block, plus bug, review and "explain it to me" prompts |
| `docs/TESTING.md` | Fixtures, the teammate's routine, bug template, manual checks, VM states |
| `schema/` | JSON Schema for reports and two synthetic samples (amber and red) for the interface |
| `texts/en.yaml` | All user-facing wording, keyed by finding id: yours to edit |
| `knowledge/` | Microsoft's seven Secure Boot certificates with facts, and where to get more references |
| `fixtures/` | Real TPM event logs with golden decodes (tpm2-tools test suite, BSD licence) and signature lists |
| `prototypes/` | The tested lab scripts, to port and compare against |
| `tools/quick-capture.sh` | Read-only evidence capture, the reference for bundle format v1 |
| `vm/` | Builds firmware variable stores for each rollover state and boots them with a software TPM |
| `ui/` | Your interface, and its data contract |
| `.github/workflows/ci.yml` | Lint and tests on every push, fixtures only |

## Pace

