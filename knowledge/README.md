# Knowledge files

Facts bcic compares against. Every file here records where it came from and when; the report shows the date, so a reader knows how fresh the reference is.

## microsoft-certs.json and certs/

The seven Microsoft Secure Boot certificates involved in the 2026 rollover, downloaded from the links Microsoft lists in its Secure Boot templates:

| File | Link |
| --- | --- |
| `kek-2011.der` | https://go.microsoft.com/fwlink/?LinkId=321185 |
| `kek-2023.der` | https://go.microsoft.com/fwlink/?linkid=2239775 |
| `windows-pca-2011.der` | https://go.microsoft.com/fwlink/p/?linkid=321192 |
| `uefi-ca-2011.der` | https://go.microsoft.com/fwlink/p/?linkid=321194 |
| `windows-uefi-2023.der` | https://go.microsoft.com/fwlink/?linkid=2239776 |
| `uefi-ca-2023.der` | https://go.microsoft.com/fwlink/?linkid=2239872 |
| `option-rom-2023.der` | http://www.microsoft.com/pkiops/certs/microsoft%20option%20rom%20uefi%20ca%202023.crt |

Verify after any refresh: `for c in certs/*.der; do openssl x509 -inform der -in "$c" -noout -subject -enddate -fingerprint -sha256; done` and compare with the JSON.

Worth noticing for the crypto-agility report: all seven, including the 2023 replacements, are RSA-2048 with SHA-256, and the 2023 ones stay valid until 2035-2038.

## Not included yet (add if time allows)

All of these live in Microsoft's `microsoft/secureboot_objects` GitHub repository. Inspect each file's real format before writing code for it.

- **Signed db update for H1.** `PostSignedObjects/Optional/DB/DBUpdate3P2023.bin` adds Microsoft UEFI CA 2023 to db and is signed with Microsoft's KEK (Google Cloud's Linux instructions use this file). It is the real `--update` input for the predictor, and the update to apply inside the VM, never on a real machine.
- **KEK update map.** `PostSignedObjects/KEK/kek_update_map.json` appears to map OEM Platform Keys to signed KEK updates. If it does, bcic can tell a user whether their maker has signed a KEK 2023 update for their exact PK, or whether only a firmware update can add it.
- **High Confidence Database.** Microsoft's list of device models it has judged safe to update, built from Windows telemetry (Microsoft support article KB5084464). Matching the machine's DMI vendor and model against it gives Linux users Microsoft's own readiness verdict for their model.
- **dbx reference.** The UEFI Forum no longer publishes dbx files; Microsoft does, in the same repository. Save the x64 dbx with its commit and date, and count its entries with our ESL parser. Until then, bcic reports the machine's own dbx count and fwupd's view of pending dbx updates.
- **SBAT reference.** The current `SbatLevel` revisions are defined in shim's `SbatLevel_Variable.txt` (rhboot/shim repository; format in `SBAT.md`). Record the latest revision and date here.

## Signature

The pack is signed: `MANIFEST.json` lists every file's SHA-256 and `MANIFEST.sig` is an Ed25519 signature over it. bcic checks both before using any fact here (`bcic knowledge verify`; the report's `KN.PACK`). After changing a file, the maintainers re-sign with `python3 tools/knowledge-sign.py --key KEY.pem --version YYYY-MM-DD`; the private key is kept outside the repository. A newer signed pack placed in `/var/lib/bcic/knowledge` (or `~/.local/share/bcic/knowledge`, or `$BCIC_KNOWLEDGE`) is used instead of this one, so facts can be updated without a new version of bcic. A pack that fails the check is never used.
