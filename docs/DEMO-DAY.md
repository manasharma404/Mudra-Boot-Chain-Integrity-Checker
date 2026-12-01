# Demo day: a live Secure Boot start, the app, then simulated attacks

*2 December 2026 · about 10 minutes · Gaurang's laptop (Secure Boot on) is the demo machine, Mana's laptop is the backup · nothing here writes firmware, the TPM or disk encryption*

The story in one line: **we show a real secure start, bcic confirms it from several independent sources, then we fake the evidence an attacker would leave and bcic catches each lie.**

## The night before (both laptops)

1. On Gaurang's laptop, in `~/bcic` (or the folder the clone has): `git fetch origin && git reset --hard origin/main`, then `python -m pytest -q` and `bats tests/` pass.
2. Restart once after the last update, so tomorrow's capture is green.
3. Make a history to show: `sudo bin/bcic capture -o ~/demo-1 && bin/bcic history add ~/demo-1 --dir ~/bcic-history`.
4. On Mana's laptop: `bash tools/demo-prep.sh` (prebuilt pages in `demo/`, the fallback if anything fails live).
5. Charge both laptops. Terminal font large. Sound on.

## 1. A secure start, live (1 minute)

Restart Gaurang's laptop in front of the evaluators: maker logo, boot loader, login. Then:

```bash
mokutil --sb-state
```

It prints `SecureBoot enabled`.

Say: the firmware just refused to run anything not signed by a key it trusts, and the TPM recorded every step. But that check is invisible and leaves no explanation. That is what Mudra adds.

## 2. Capture and verdict (2 minutes)

```bash
sudo bin/bcic capture -o ~/demo-live
```

```bash
bin/bcic analyse ~/demo-live --plain | head -20
```

Say: the capture only reads, inside a sandbox where the operating system makes the firmware read-only; the report proves it ("The capture could not change your firmware"). Expected verdict after the fresh restart: green, "Started securely". If it is amber, read the reason aloud: it is real (for example an update waiting for a restart), which is the tool doing its job.

## 3. Mudra (2 minutes)

```bash
bin/bcic analyse ~/demo-live --history ~/bcic-history --json -o ~/demo-live.json && bin/bcic app ~/demo-live.json
```

Show: the launch and chime, then click the keys.
- **Verdict / Plain:** the answer in plain words.
- **Expert:** the witnesses (three sources agree Secure Boot was on; the key lists equal what was measured) and the replay table: every PCR recomputed from the log equals the TPM.
- **History:** the starts recorded so far; the chain verifies.

For What-if, close the window and run the prediction for the next Microsoft update:

```bash
bin/bcic predict ~/demo-live --scenario revoke-uefi-2011 --json -o ~/whatif.json && bin/bcic app ~/whatif.json
```

Key **What-if**: this machine would still start, PCR 7 would change, and the checklist says what to have ready.

## 4. Simulated attacks (3 minutes)

Say first, plainly: **we never attack real firmware; bcic and our own rules forbid writing it. So we do what malware would do to the evidence: we edit copies of the capture, and show that bcic catches each edit.**

```bash
bash tools/demo-tamper.sh ~/demo-live ~/attacks
```

It makes four tampered copies; the original capture is untouched. Show them in this order:

**A. Malware edits the boot record** to hide a swapped boot loader:

```bash
bin/bcic analyse ~/attacks/1-forged-record --plain | head -20
```

Red: "The boot record does not match the security chip" (replay differs in PCR 4), and "The capture was changed after it was made" (checksums).

**B. A careful attacker also rewrites the checksums:**

```bash
bin/bcic analyse ~/attacks/2-forged-and-covered --plain | head -20
```

Still red. Say: the checksum warning is gone, but the TPM's values cannot be forged by software, so the replay still exposes the edit. This is why we check the log against the chip, not against itself.

**C. Malware lies about Secure Boot** (the setting says off, the record says on):

```bash
bin/bcic analyse ~/attacks/4-secureboot-lie --plain | head -20
```

Red: "Sources disagree about Secure Boot": variable now off, PCR 7 measurement and kernel log say on. One source alone would have believed the lie.

**D. A boot loader on disk is replaced** after start:

```bash
bin/bcic analyse ~/attacks/3-swapped-loader --plain | head -20
```

Amber: "Boot programs changed since start-up": our hash of the file no longer matches what the firmware measured.

Show one in the app, so the red screen is seen:

```bash
bin/bcic analyse ~/attacks/2-forged-and-covered --json -o ~/attack.json; bin/bcic app ~/attack.json
```

Key **Expert**: the replay table, PCR 4 marked as a mismatch.

## 5. If there is time: tampering with history or attestation (1 to 2 minutes)

History: `cp -r ~/bcic-history ~/h2 && sed -i 's/"captured_utc": "2026/"captured_utc": "2025/' ~/h2/000001.json && bin/bcic history verify --dir ~/h2`: verify names the edited record.

Attestation between the laptops: `docs/TEAMMATE-FINAL.md`, step 7.

## 6. Close with the limits (1 minute)

bcic runs on the machine it checks, so kernel malware could lie to it; attestation to a second machine narrows that. It sees what firmware exposes to Linux, not the flash chip. A genuine log is not the same as a good one. The predictor is the EDK2 model, validated on OVMF in six scenarios.

## If this breaks

| What happens | Do this |
| --- | --- |
| The laptop does not come back after the restart | Present from Mana's laptop: the prebuilt pages in `demo/` and the steps 2 to 4 on the saved capture `captures/teammate-after-reboot-20261130T164105Z` |
| `capture` asks for a password | It needs `sudo`; type Gaurang's password (never ours) |
| The verdict is amber, not green | Read the reason aloud: it is real evidence, then carry on |
| `bin/bcic app` does not open a window | `bin/bcic report ~/demo-live -o ~/demo.html` and open the file in the browser; same for the attack copies |
| `demo-tamper.sh` fails | Run it on the saved capture in `captures/`, or show the prebuilt pages |
| Anything else | Say what happened, then show the prebuilt page for that step |
