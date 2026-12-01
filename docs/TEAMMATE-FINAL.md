# bcic: final run-through

*1 December 2026, evening · both laptops · about 40 minutes · nothing here changes firmware settings, the TPM's stored keys or disk encryption*

This is the dress rehearsal for tomorrow's demo and viva. Your laptop is the one being checked; Mana's laptop checks it. New since round 3: a launch animation and sound in the app, larger text, a "before you update" checklist, a summary you can paste into a forum, a signed knowledge pack, a list of every boot measurement, and attestation (your TPM signs what it measured, Mana's laptop checks the signature).

## The one rule

**Never run anything that changes firmware settings, the TPM's stored keys or disk encryption.** Step 7 asks the TPM to sign something with a temporary key; nothing is stored in it, and that is all it does. If anything asks "are you sure?" or wants to change something, stop and message Mana.

## 1. Update and install

The repository's history was tidied on 1 December, so a plain `git pull` will refuse. Run this once instead. It replaces the tracked files with the new history; your captures and other untracked files stay.

```bash
cd ~/bcic && git fetch origin && git reset --hard origin/main
```

```bash
sudo pacman -S --needed tpm2-tools swtpm python-pywebview libnotify
```

`swtpm` is a software TPM that only the tests use; it never touches the real one.

## 2. Tests

```bash
python -m pytest -q
```

```bash
bats tests/
```

Expected: every test passes; a few are skipped because they need root. Send the last line of each.

## 3. Capture the current boot

Restart first if you have not since 30 November: the kernel updated then, and this capture should show the update was accepted (the boot-files check should be green again).

```bash
sudo bin/bcic capture -o ~/bcic-final
```

```bash
bin/bcic analyse ~/bcic-final --plain | head -20
```

## 4. The new checks

```bash
bin/bcic preflight ~/bcic-final
```

```bash
bin/bcic analyse ~/bcic-final --markdown > ~/bcic-summary.md
```

Open `~/bcic-summary.md` and check it holds no serial number, disk ID or boot ID (they show as `[id removed]`).

```bash
bin/bcic knowledge verify
```

Expected: "signature and every file hash verify".

## 5. History: what changed since your last capture

```bash
bin/bcic history add ~/bcic-final --dir ~/bcic-history
```

```bash
bin/bcic history verify --dir ~/bcic-history
```

```bash
bin/bcic history list --dir ~/bcic-history
```

If the list shows an earlier record, compare it with the new one (use the two numbers the list shows):

```bash
bin/bcic history diff 2 3 --dir ~/bcic-history
```

After the kernel update this should name a changed boot program in PCR 4.

## 6. The app

```bash
bin/bcic analyse ~/bcic-final --history ~/bcic-history --json -o ~/bcic-final.json
```

```bash
bin/bcic app ~/bcic-final.json
```

Turn the sound on first. Check, and note anything that looks or sounds wrong:

- On opening (about 3 seconds): a small spark flashes with a very short, quiet chime, a line of light appears and "Reading how this computer started" types above it, the line rises into a glowing key with the M, and that key flies into the middle of the key row as the other keys rise. A click skips it.
- The sentence under the headline is large and readable; the buttons are big.
- Click each key: the row turns like a wheel until that key is in the middle, and the headline, the sentence and the white button change to say what that mode shows for your computer. Also try the left and right arrow keys, and a sideways swipe on the touchpad over the keys.
- Scroll down: a blue glow and slowly drifting orbs come up behind the report; Plain view shows the checks in two columns with glowing section headings.
- Expert: a long "Event log" table at the bottom, one row per measurement in PCRs 0 to 7.
- What-if: "Before you install an update" checklist.
- At the bottom of any view: "Copy summary for a forum post", "Save report as HTML", "Open the evidence folder". Try all three.
- The footer says "knowledge pack 2026-12-01, signed".

Then the notification:

```bash
bin/bcic notify ~/bcic-final.json
```

It should say "1 thing needs attention" (singular) or name the verdict, with an "Open report" button.

## 7. Attestation, with Mana

Mana runs this on the checking laptop and sends you the long hex number it prints:

```bash
bin/bcic attest challenge
```

You run this with that number (it captures again, then your TPM signs PCRs 0 to 7 together with the number):

```bash
sudo bin/bcic attest quote --nonce PASTE-THE-NUMBER -o ~/bcic-quote
```

```bash
tar czf ~/bcic-quote.tar.gz -C ~ bcic-quote
```

Send `~/bcic-quote.tar.gz` to Mana, who runs this on the checking laptop:

```bash
tar xzf bcic-quote.tar.gz && bin/bcic attest verify bcic-quote --nonce nonce.txt --html -o attest.html
```

Expected: "The security chip signed this report" and "The report matches what the security chip signed" both green, and witness W9 agreeing in the Expert view.

## 8. Optional: install it as a package

```bash
cd ~/bcic/packaging/arch && makepkg -si && cd ~/bcic
```

```bash
bcic --help | head -3 && man bcic | head -20
```

```bash
sudo pacman -R bcic
```

## Send back

- The last line of `pytest` and of `bats`.
- `~/bcic-final` as a tarball: `tar czf ~/bcic-final.tar.gz -C ~ bcic-final`
- `~/bcic-quote.tar.gz` (step 7).
- The output of steps 4 and 5 (copy the terminal text).
- A short note or phone video of the app opening (animation and sound), and a screenshot of the notification.
- Anything that looked wrong, with what you did just before.
