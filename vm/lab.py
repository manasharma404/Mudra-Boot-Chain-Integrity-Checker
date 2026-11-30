"""Host-side helpers for vm/ground-truth.sh, the H1 ground truth in QEMU and OVMF.

  PYTHONPATH=lib python3 vm/lab.py owner                      print the lab owner GUID
  PYTHONPATH=lib python3 vm/lab.py esl OUT ms CERT_ID...      list of Microsoft certificates (knowledge/certs)
  PYTHONPATH=lib python3 vm/lab.py esl OUT lab FILE.der...    list of lab certificates
  PYTHONPATH=lib python3 vm/lab.py dualsign SIGNED.efi SIG.p7 OUT.efi
  PYTHONPATH=lib python3 vm/lab.py results WORK OUT.tsv
  PYTHONPATH=lib python3 vm/lab.py states WORK OUT.tsv        objective 4: bcic on each rollover state
"""

from __future__ import annotations

import json
import struct
import sys
import uuid
from pathlib import Path

from bcic import predict as pr
from bcic.parsers import pe

LAB_OWNER = "b0c1cab0-0b0e-4c4b-9c1c-1ab0b0c1c1ab"   # made up for the lab: owns the lab certificates


def esl(ders: list[bytes], owner: str) -> bytes:
    """One X.509 signature list per certificate, the layout of predict.esl_for."""
    out = b""
    for der in ders:
        size = 16 + len(der)
        out += (uuid.UUID(pr.X509_TYPE).bytes_le + struct.pack("<III", 28 + size, 0, size)
                + uuid.UUID(owner).bytes_le + der)
    return out


def dualsign(signed: bytes, sig: bytes) -> bytes:
    """Append a second WIN_CERTIFICATE (PKCS#7) to an image sbsign signed once. The Authenticode hash
    leaves out the certificate table, so both signatures cover the same image."""
    img = pe.parse(signed)
    if len(img.signatures) != 1:
        raise SystemExit("dualsign: expected an image with exactly one signature")
    at = struct.unpack_from("<I", signed, 0x3C)[0] + 24
    entry = at + (112 if struct.unpack_from("<H", signed, at)[0] == pe.PE32_PLUS else 96) + 4 * 8
    off, size = struct.unpack_from("<II", signed, entry)
    if off + size != len(signed):
        raise SystemExit("dualsign: the certificate table does not end the file")
    pad = bytes(-size % 8)
    win = struct.pack("<IHH", 8 + len(sig), 0x0200, 0x0002) + sig
    win += bytes(-len(win) % 8)
    out = bytearray(signed + pad + win)
    struct.pack_into("<II", out, entry, off, size + len(pad) + len(win))
    h, check = img.authenticode(signed), pe.parse(bytes(out))
    if len(check.signatures) != 2 or check.authenticode(bytes(out)) != h or not all(h in s.data for s in check.signatures):
        raise SystemExit("dualsign: the result does not carry two signatures over the same image")
    return bytes(out)


def _pcr7(bundle: Path) -> dict[str, str]:
    """bank -> PCR 7 as the VM's TPM reported it (pcrs/<bank>.txt)."""
    out = {}
    for f in sorted((bundle / "pcrs").glob("*.txt")):
        for line in f.read_text().split("\n"):
            parts = line.split()
            if len(parts) == 2 and parts[0] == "7":
                out[f.stem] = parts[1].lower()
    return out


def _load(path: Path) -> dict | None:
    return json.loads(path.read_text()) if path.exists() else None


def _boots(report: dict | None) -> str:
    sev = next((f["severity"] for f in (report or {}).get("findings", []) if f["id"] == "H1.BOOT"), None)
    return {"green": "yes", "red": "no"}.get(sev, "unknown")


def _same(pred: dict | None, key: str, actual: dict[str, str]) -> str:
    """'yes' when the prediction equals the TPM in every bank both have, '-' when there is nothing to compare."""
    rows = [r for r in (pred or {}).get("prediction", {}).get("pcr7", []) if r["bank"] in actual]
    if not rows:
        return "-"
    return "yes" if all(r[key] == actual[r["bank"]] for r in rows) else "NO"


def _sha256(pred: dict | None, key: str) -> str:
    rows = [r for r in (pred or {}).get("prediction", {}).get("pcr7", []) if r["bank"] == "sha256"]
    return rows[0][key][:16] if rows else "-"


def results(work: Path, out: Path) -> int:
    head = ["scenario", "boot image", "update applied in the VM", "replay of before = TPM",
            "PCR 7 predicted from the update", "PCR 7 predicted from the VM's variables", "PCR 7 after (TPM)",
            "update prediction right", "variables prediction right", "boots: predicted", "boots: actual",
            "boot prediction right"]
    rows = []
    for meta_file in sorted(work.glob("*/meta.json")):
        meta, d = json.loads(meta_file.read_text()), meta_file.parent
        before = work / "runs" / f"{meta['scenario']}-before" / "bundle"
        after = work / "runs" / f"{meta['scenario']}-after" / "bundle"
        pu, pv = _load(d / "pred-update.json"), _load(d / "pred-vars.json")
        applied = (d / "applied.txt").read_text() if (d / "applied.txt").exists() else ""
        now, then = _pcr7(before) if before.exists() else {}, _pcr7(after) if after.exists() else {}
        boots, booted = _boots(pu), "yes" if after.exists() else "no"
        rows.append([meta["scenario"], meta["image"],
                     "FAILED" if "FAILED" in applied else ("yes" if "applied" in applied else "no"),
                     _same(pu, "current", now),
                     "-" if boots == "no" else _sha256(pu, "predicted"),   # no PCR 7 when it would not start
                     _sha256(pv, "predicted"), then.get("sha256", "")[:16] or "did not boot",
                     _same(pu, "predicted", then), _same(pv, "predicted", then), boots, booted,
                     "-" if boots == "unknown" else ("yes" if boots == booted else "NO")])
    versions = (work / "versions.txt").read_text().strip() if (work / "versions.txt").exists() else ""
    text = (f"# {versions}\n" if versions else "") + "\n".join("\t".join(r) for r in [head] + rows) + "\n"
    out.write_text(text)
    sys.stdout.write(text)
    return 0


STATES = [("2011 world", "add-2023-before"), ("2023 world", "add-2023-after"),
          ("2023 world, Windows PCA 2011 revoked", "revoke-windows-pca-2011-after"),
          ("2023 world, UEFI CA 2011 revoked", "revoke-uefi-2011-after")]


def states(work: Path, out: Path) -> int:
    """Objective 4: what bcic says about each rollover state, from the reports of the VM boots."""
    head = ["state", "verdict", "2023 certificates missing", "Windows boot managers (RO.DB.WINDOWS)",
            "third-party boot loaders (RO.DB.UEFICA2011)", "findings that need attention"]
    rows = []
    for label, run in STATES:
        r = _load(work / "states" / f"{run}.json")
        if r is None:
            rows.append([label, "not captured", "-", "-", "-", "-"])
            continue
        found = {f["id"]: f for f in r["findings"]}

        def say(fid: str) -> str:                  # the finding's exact facts, which differ by state
            return f'{found[fid]["severity"]}: {found[fid]["expert"]}' if fid in found else "-"
        missing = [i["id"] for i in r.get("readiness") or [] if not i.get("present") and i["id"].endswith("2023")]
        attention = [f'{f["id"]} ({f["severity"]})' for f in r["findings"] if f["severity"] in ("amber", "red")]
        rows.append([label, r["verdict"]["severity"], ", ".join(missing) or "none", say("RO.DB.WINDOWS"),
                     say("RO.DB.UEFICA2011"), ", ".join(attention) or "none"])
    text = "\n".join("\t".join(r) for r in [head] + rows) + "\n"
    out.write_text(text)
    sys.stdout.write(text)
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        raise SystemExit(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "owner":
        print(LAB_OWNER)
    elif cmd == "esl" and len(args) >= 3:
        data = pr.esl_for(args[2:]) if args[1] == "ms" else esl([Path(a).read_bytes() for a in args[2:]], LAB_OWNER)
        Path(args[0]).write_bytes(data)
    elif cmd == "dualsign" and len(args) == 3:
        Path(args[2]).write_bytes(dualsign(Path(args[0]).read_bytes(), Path(args[1]).read_bytes()))
    elif cmd == "results" and len(args) == 2:
        return results(Path(args[0]), Path(args[1]))
    elif cmd == "states" and len(args) == 2:
        return states(Path(args[0]), Path(args[1]))
    else:
        raise SystemExit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
