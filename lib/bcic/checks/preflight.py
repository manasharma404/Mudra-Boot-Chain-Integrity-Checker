"""Preflight: before a risky change (a Secure Boot db, dbx or KEK update, or a firmware update), what
could go wrong on this machine and what to have ready.

Most items reuse findings other checks already made (KEK 2023, variable-store space, TPM-unlocked
disks, Secure Boot state). The new evidence is Windows on the same machine: a boot entry named
"Windows Boot Manager" means Windows is installed, and a partition whose filesystem lsblk reports as
"BitLocker" is encrypted by BitLocker, which normally seals its key to PCR 7 when Secure Boot is on.
Changing db, dbx or KEK changes PCR 7, so Windows may then ask for the BitLocker recovery key once.
"""

from __future__ import annotations

import struct

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model

CAT = "encryption"
GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def boot_entries(m: Model) -> dict[str, str]:
    """Boot#### -> description, from the EFI_LOAD_OPTION in each variable (4-byte attribute header first).
    EFI_LOAD_OPTION: Attributes u32, FilePathListLength u16, Description (UTF-16LE, NUL-terminated)."""
    out = {}
    for rel in m.bundle.list("efivars/"):
        name = rel.rsplit("/", 1)[-1]
        if not (name.startswith("Boot") and name.endswith(GLOBAL) and len(name) == 8 + 1 + len(GLOBAL)):
            continue
        data = (m.bundle.read(rel) or b"")[4:]
        if len(data) < 8:
            continue
        text = data[6:]
        end = next((i for i in range(0, len(text) - 1, 2) if text[i:i + 2] == b"\0\0"), len(text) // 2 * 2)
        out[name[:8]] = text[:end].decode("utf-16-le", errors="replace")
    return out


def bitlocker_volumes(m: Model) -> list[str]:
    """Partitions lsblk reports with the filesystem type BitLocker (system/lsblk.txt)."""
    raw = (m.bundle.read("system/lsblk.txt") or b"").decode("utf-8", "replace").splitlines()
    out = []
    for line in raw[1:]:
        cols = line.split()
        if len(cols) >= 3 and cols[2].lower() == "bitlocker":
            out.append(cols[0].lstrip("|`-"))
    return out


def check(m: Model, texts: Texts) -> list[Finding]:
    """PF.WINDOWS / PF.BITLOCKER: facts (info); preflight() turns them into steps."""
    windows = [k for k, d in boot_entries(m).items() if "windows boot manager" in d.lower()]
    locked = bitlocker_volumes(m)
    if locked:
        return [make("PF.BITLOCKER", "info", CAT, texts,
                     f"BitLocker volume(s): {', '.join(locked)}"
                     + (f"; Windows Boot Manager in {', '.join(windows)}" if windows else "")
                     + ". BitLocker with Secure Boot seals its key to PCR 7 by default; a db, dbx or KEK change "
                       "alters PCR 7, so Windows may ask for its recovery key once.",
                     params={"volumes": locked},
                     evidence=[Evidence(v, "filesystem type BitLocker", "system/lsblk.txt") for v in locked])]
    if windows:
        return [make("PF.WINDOWS", "info", CAT, texts,
                     f"Windows Boot Manager in {', '.join(windows)}; no BitLocker volume seen by lsblk "
                     "(a locked volume can still be missed if lsblk could not read it).",
                     evidence=[Evidence(w, "Windows Boot Manager", f"efivars/{w}-{GLOBAL}") for w in windows])]
    return []


def preflight(found: list[Finding], tpm_disks: list[str]) -> list[dict]:
    """The checklist before installing a Secure Boot or firmware update, from findings already made."""
    by = {f.id: f for f in found}
    items = []

    def item(iid: str, severity: str, title: str, detail: str) -> None:
        items.append({"id": iid, "severity": severity, "title": title, "detail": detail})

    sb = by.get("SB.STATE")
    if sb:
        item("secure-boot", "green" if sb.severity == "green" else "info", "Secure Boot state",
             "Secure Boot is on and in deployed mode." if sb.severity == "green" else
             "Secure Boot is not fully on: updates to its lists change little until it is.")
    kek = by.get("RO.KEK2023")
    if kek:
        item("kek-2023", "green" if kek.severity == "green" else "amber", "Can accept new Microsoft updates",
             "The 2023 key-exchange key is present, so signed db and dbx updates can be installed."
             if kek.severity == "green" else
             "The 2023 key-exchange key is missing: install it first (fwupdmgr offers it when your maker "
             "has one), or new Microsoft updates to db and dbx cannot be applied.")
    nv = by.get("RO.NVRAM")
    if nv:
        item("nvram", "amber" if nv.severity == "amber" else "green", "Room in the firmware's variable store",
             nv.expert)
    item("tpm-disks", "amber" if tpm_disks else "green", "Disks that unlock with the security chip",
         f"{', '.join(tpm_disks)} unlock with the TPM using PCR 7: the first start after the update asks for "
         "the recovery key. Have it ready, then re-enrol (systemd-cryptenroll)." if tpm_disks else
         "No disk here unlocks with the TPM using PCR 7.")
    bl, win = by.get("PF.BITLOCKER"), by.get("PF.WINDOWS")
    if bl:
        item("bitlocker", "amber", "Windows with BitLocker on this machine",
             bl.expert + " Find the BitLocker recovery key (in the Microsoft account at "
             "aka.ms/myrecoverykey, or printed) before the update.")
    elif win:
        item("bitlocker", "info", "Windows on this machine", win.expert + " If BitLocker is on in Windows, "
             "have its recovery key ready before the update.")
    else:
        item("bitlocker", "green", "Windows and BitLocker", "No Windows boot entry and no BitLocker volume found.")
    item("recovery", "info", "Before any firmware or Secure Boot update",
         "Keep every recovery key and the firmware settings password at hand, plug in the charger, and "
         "know how to reach the firmware's boot menu. bcic never installs updates itself.")
    return items
