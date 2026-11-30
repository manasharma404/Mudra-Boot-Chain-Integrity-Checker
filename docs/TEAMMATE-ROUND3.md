# bcic: teammate round 3

*30 November 2026 · about 20 minutes · nothing here changes firmware, the TPM or disk encryption*

Round 2 checked out completely. On all three of your boots bcic is green, all seven Microsoft certificates are present, every witness agrees, the boot history verifies, and nothing changed between restarts. bcic's own capture saw the firmware variables read-only, which is the guarantee we want.

One thing needs a follow-up: the check in step 3 last time printed `rw`. That command used only one sandbox setting (`ProtectKernelTunables`), which turns out not to be enough on your systemd. bcic uses more settings, and those worked. Step 2 below finds out which setting does the job. After that, you try the app for the first time.

## The one rule

**Never run anything that changes firmware settings, the TPM or disk encryption.** Installing the app's packages in step 5 is normal software and is fine. If anything else asks "are you sure?" or wants to change something, stop and message me.

## 1. Update

```bash
cd ~/bcic && git pull
```

## 2. Sandbox follow-up

Three read-only commands: your systemd version, then two checks of how the firmware variables are mounted. For the two checks, the first word of the output is what I need (`ro` or `rw`).

```bash
systemctl --version | head -1
```

```bash
sudo systemd-run --pipe --wait -p ProtectSystem=strict findmnt -no OPTIONS /sys/firmware/efi/efivars
```

```bash
sudo systemd-run --pipe --wait -p ProtectKernelTunables=yes -p ProtectSystem=strict -p PrivateNetwork=yes -p NoNewPrivileges=yes findmnt -no OPTIONS /sys/firmware/efi/efivars
```

The last one uses exactly bcic's settings and should start with `ro`.

## 3. Readiness, word for word

Last time I only saw a summary of this. Please send the exact output (a screenshot is fine):

```bash
bash prototypes/readiness.sh
```

## 4. Boot history and the report

This records your two round-2 boots in a tamper-evident history, checks it, and builds the report with the history included.

```bash
bin/bcic history add ~/bcic-b2 --dir ~/bcic-history
```

```bash
bin/bcic history add ~/bcic-after-reboot --dir ~/bcic-history
```

```bash
bin/bcic history verify --dir ~/bcic-history
```

```bash
bin/bcic analyse ~/bcic-after-reboot --history ~/bcic-history --json -o ~/bcic-report.json
```

```bash
bin/bcic report ~/bcic-after-reboot --history ~/bcic-history -o ~/bcic-report.html
```

`verify` should end with "the chain verifies". Then open `~/bcic-report.html` in your browser and click each of the five glass keys.

## 5. The desktop app (first run)

Install the window library and the notification tool:

```bash
sudo pacman -S --needed python-pywebview python-gobject webkit2gtk-4.1 libnotify
```

Open the app on your report. A window called Mudra opens: click each key, scroll the report, then close the window.

```bash
bin/bcic app ~/bcic-report.json
```

Then the login notification. One should appear; click "Open report" and the window should open.

```bash
bin/bcic notify ~/bcic-report.json
```

## Send back

1. Step 2: the three outputs.
2. Step 3: the readiness table.
3. Step 4: the output of `verify`, and screenshots of the browser report's Verdict, Expert and History views.
4. Step 5: a screenshot of the Mudra window and of the notification, and whether "Open report" opened the window.
5. Anything that printed an error: the full text, using the bug template in `docs/TEAMMATE.md`.

> Please don't update the system or the kernel before the evaluation. With your own Secure Boot keys, a kernel that is not re-signed would stop the laptop from starting.

