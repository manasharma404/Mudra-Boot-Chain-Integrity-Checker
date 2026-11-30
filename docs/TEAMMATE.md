# bcic: teammate guide

Thanks for testing. **bcic** (Boot Chain Integrity Checker) is our capstone tool: it reads how a Linux laptop booted (Secure Boot, the TPM's boot measurements, the certificate lists in the firmware) and explains it in plain words. Your laptop is our only real machine with Secure Boot **on**, so your captures are the project's test data.

Your role: install a few read-only tools, capture your machine's boot evidence, and later test each build and report bugs. You never edit code.

## The one rule

**Never run anything that changes firmware settings, the TPM or disk encryption.** Everything in this guide only reads. In particular, do not:

- change anything in the BIOS/UEFI setup screen (including "reset to default keys" or turning Secure Boot off);
- run `fwupdmgr update` / `install`, any `fwupdtool`, `sbctl`, `efi-updatevar`, or `mokutil --import` / `--delete` / `--reset`;
- run any `tpm2_clear`, `tpm2_nvwrite`, `tpm2_evictcontrol`, `tpm2_pcrextend` or similar;
- run `systemd-cryptenroll` or `cryptsetup luksAddKey` / `luksKillSlot` / `token remove`.

The package manager asking "Do you want to continue?" while installing the tools in step 1 is expected: answer yes. Anything else that asks "are you sure?", wants to change something, or does something you didn't expect: **stop and message me** before going further.

## Step 1: install the tools (5 minutes)

First, which distribution do you run?

```bash
grep -E '^(PRETTY_NAME|ID|VERSION_ID)=' /etc/os-release
```

Then run the one install line for it:

**Ubuntu / Debian / Linux Mint / Pop!_OS**
```bash
sudo apt install tpm2-tools mokutil efitools sbsigntool openssl python3 python3-cryptography python3-yaml
```
(Debian-family distributions call it `sbsigntool`, without the final "s".)

**Fedora**
```bash
sudo dnf install tpm2-tools mokutil efitools sbsigntools openssl python3 python3-cryptography python3-pyyaml
```

**Arch / EndeavourOS / Manjaro**
```bash
sudo pacman -S --needed tpm2-tools mokutil efitools sbsigntools openssl python python-cryptography python-yaml
```

**Anything else:** don't guess. Send me the output of the `grep` line above and I'll send you the right command.

All of these are standard packages from your distribution. Installing them changes nothing in your firmware, TPM or disk setup.

## Step 2: check how your disk unlocks (2 minutes, read-only)

If your disk is encrypted and unlocks with the TPM, a firmware change could make it ask for its recovery key. bcic never makes such changes, but we want the key at hand anyway.

```bash
for d in $(lsblk -rno PATH,FSTYPE | awk '$2=="crypto_LUKS"{print $1}'); do echo "== $d"; sudo cryptsetup luksDump "$d" | sed -n '/^Tokens:/,/^Digests:/p'; done
```

- **No output at all:** your disk isn't LUKS-encrypted. Nothing to do.
- **`Tokens:` followed directly by `Digests:`:** encrypted, unlocked by passphrase only. Fine.
- **A line saying `systemd-tpm2`:** your disk unlocks with the TPM. **Find your recovery key or passphrase now** and keep it where you can reach it without this laptop. Tell me you have it.

(`luksDump` only prints the disk's header, so this command changes nothing.)

## Step 3: capture your boot evidence (1 minute)

I've sent you `quick-capture.sh`. Save it to your Downloads folder. First check it arrived intact. The checksum must match exactly:

```bash
sha256sum ~/Downloads/quick-capture.sh
```
Expected: `4204080192d919116e06b5cdbc32fd9874e6ffbcdb75ab2136fdbdea769f521f`

If it doesn't match, stop and tell me. Otherwise run it:

```bash
sudo bash ~/Downloads/quick-capture.sh
```

**What it does:** it copies the firmware's boot measurement log, the TPM's PCR values (fingerprints of everything that ran at boot), the Secure Boot certificate lists, and copies of the boot programs on your EFI partition into one `.tar.gz` file in your home folder. It needs `sudo` only because Linux lets only root read the boot log. It writes nothing except that one file.

**What it leaves out:** serial numbers, system UUIDs, TPM endorsement certificates, MAC addresses, hostnames, and any disk-encryption key material. If you'd also rather not share your kernel command line and boot-menu entries, add `--redact`: `sudo bash ~/Downloads/quick-capture.sh --redact`.

At the end it prints `Done: /home/<you>/bcic-capture-<date>.tar.gz` and a summary line.

## Step 4: send these back to me

1. The `bcic-capture-….tar.gz` file, over a private channel (direct message or email, not a group or public link).
2. This text, filled in:

```
Distribution:      <PRETTY_NAME from step 1>
Install:           <worked / error: paste it>
Secure Boot:       <output of: mokutil --sb-state>
Laptop:            <maker and model>
Disk unlock:       <not encrypted / passphrase only / systemd-tpm2, and I have my recovery key>
Capture summary:   <paste the two lines after "Done:">
```

That's all for now.

## Later: testing each build

When the code is ready for you I'll add you to the private GitHub repository. Then:

1. Accept the invitation email, then `git clone https://github.com/manasharma404/bcic.git && cd bcic`.
2. For each new build: `git pull`, then `bin/bcic analyse ~/bcic-capture-<date>.tar.gz --plain` and `--expert`.
3. Compare with what the system tools say: `mokutil --sb-state`, `sudo tpm2_pcrread sha256`.
4. Anything wrong, surprising or unclear: send a bug report in this format:

```
Build:     <output of: git rev-parse --short HEAD>
Machine:   <maker model>, <distribution>, <output of: uname -r>
Capture:   <file name of the capture you used>
Command:   <exact command>
Expected:  <what, and which tool or document says so>
Actual:    <what happened>
Output:    <paste>
```

## If something goes wrong

| You see | Do this |
| --- | --- |
| `$'\r': command not found` | The file picked up Windows line endings in transit. Tell me; don't edit it. |
| `Run it with sudo` | You ran it without `sudo`. Run the command exactly as written. |
| `N sources could not be read` | Normal: some machines lack some sources. Send the file anyway; the list is inside it. |
| A package "not found" during install | Send me the exact error and your distribution. |
| Anything asks to change firmware, TPM or disk settings | Answer no, stop, and message me. |
