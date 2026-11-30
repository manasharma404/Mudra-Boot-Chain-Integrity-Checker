"""RO.* findings: readiness for the 2026 Secure Boot certificate rollover (docs/FINDINGS.md).

A certificate counts as trusted only when its exact bytes (SHA-256 fingerprint) are in the store
and it is not revoked in dbx. Names are never enough.
"""

from __future__ import annotations

import re

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model

CAT = "rollover"
REFS = ["knowledge/microsoft-certs.json"]
# Readiness finding for each certificate whose absence matters.
FINDING_FOR = {"kek-2023": "RO.KEK2023", "uefi-ca-2023": "RO.DB.UEFICA2023",
               "uefi-ca-2011": "RO.DB.UEFICA2011", "option-rom-2023": "RO.DB.OPTIONROM2023",
               "windows-pca-2011": "RO.DB.WINDOWS", "windows-uefi-2023": "RO.DB.WINDOWS"}
MICROSOFT_2023 = {"kek-2023", "uefi-ca-2023", "windows-uefi-2023", "option-rom-2023"}


def trusted_ids(m: Model) -> dict[str, set[str]]:
    """Store name -> ids of known certificates present and not revoked in dbx."""
    revoked = {c.sha256 for _, c in m.stores["dbx"].certs} if "dbx" in m.stores else set()
    revoked |= {e.data.hex() for e in m.stores["dbx"].db.entries("sha256")} if "dbx" in m.stores else set()
    out = {}
    for name in ("KEK", "db"):
        s = m.stores.get(name)
        out[name] = {c.known_id for _, c in s.certs if c.known_id and c.sha256 not in revoked} if s else set()
    return out


def readiness(m: Model) -> list[dict]:
    have = trusted_ids(m)
    rows = []
    for c in m.knowledge.by_sha256.values():
        row = {"id": c["id"], "label": c["subject_cn"], "store": c["store"],
               "present": c["id"] in have.get(c["store"], set()),
               "needed_for": c["role"].split(". ")[0].rstrip(".")}
        if c["id"] in FINDING_FOR:
            row["finding"] = FINDING_FOR[c["id"]]
        rows.append(row)
    return rows


def check(m: Model, texts: Texts) -> list[Finding]:
    if m.bundle.manifest.get("efi") is False:
        return []
    out: list[Finding] = []
    have = trusted_ids(m)
    kek, db = have["KEK"], have["db"]
    if "KEK" in m.stores:
        ev = [Evidence("KEK", ", ".join(sorted(kek)) or "no Microsoft KEK", "efivars/KEK")]
        out.append(make("RO.KEK2023", "green", CAT, texts, "Microsoft Corporation KEK 2K CA 2023 is in KEK.",
                        variant="present", evidence=ev, refs=REFS) if "kek-2023" in kek else
                   make("RO.KEK2023", "amber", CAT, texts,
                        "Microsoft Corporation KEK 2K CA 2023 is not in KEK (or is revoked in dbx).",
                        evidence=ev, refs=REFS))
    if "db" in m.stores:
        ev = [Evidence("db", ", ".join(sorted(db)) or "no Microsoft certificate", "efivars/db")]
        out.append(make("RO.DB.UEFICA2023", "green", CAT, texts, "Microsoft UEFI CA 2023 is in db.",
                        variant="present", evidence=ev, refs=REFS) if "uefi-ca-2023" in db else
                   make("RO.DB.UEFICA2023", "amber", CAT, texts,
                        "Microsoft UEFI CA 2023 is not in db (or is revoked in dbx).", evidence=ev, refs=REFS))
        listed = {c.known_id for _, c in m.stores["db"].certs if c.known_id}   # in db, revoked or not

        def where(cid: str) -> str:
            return "in db" if cid in db else ("in db but revoked in dbx" if cid in listed else "not in db")
        for fid, cid, what in (("RO.DB.UEFICA2011", "uefi-ca-2011", "Microsoft Corporation UEFI CA 2011"),
                               ("RO.DB.OPTIONROM2023", "option-rom-2023", "Microsoft Option ROM UEFI CA 2023")):
            present = cid in db
            out.append(make(fid, "info", CAT, texts, f"{what} is {where(cid)}.",
                            variant=None if present else "absent", evidence=ev, refs=REFS))
        win = [w if w in db else f"{w} (revoked in dbx)"
               for w in ("windows-pca-2011", "windows-uefi-2023") if w in listed]
        out.append(make("RO.DB.WINDOWS", "info", CAT, texts,
                        f"Windows certificates in db: {', '.join(win) or 'none'}.",
                        params={"present": win}, evidence=ev, refs=REFS))
    out += _approver(m, texts)
    out += _dbx(m, texts)
    out += _sbat(m, texts)
    out += _nvram(m, texts)
    return out


def _approver(m: Model, texts: Texts) -> list[Finding]:
    approvals = [a for a in m.authorities if a.name == "db"]
    if not approvals:
        why = "no event log" if m.log is None else "no db authority events in PCR 7 (Secure Boot off, or nothing was verified)"
        return [make("RO.BOOT.APPROVER", "info", CAT, texts, f"No approving certificate recorded: {why}.",
                     variant="none")]
    evidence, ids = [], []
    for a in approvals:
        c = a.cert
        label = (c.known_id or c.subject_cn or c.subject) if c and not c.problems else f"hash {a.data[16:].hex()}"
        ids.append(c.known_id if c else None)
        evidence.append(Evidence(f"event {a.event_index}", f"{label} (owner {a.owner})", "eventlog PCR 7"))
    names = "; ".join(e.value for e in evidence)
    if any(i in MICROSOFT_2023 for i in ids):
        return [make("RO.BOOT.APPROVER", "green", CAT, texts, f"Approved by a 2023 certificate: {names}.",
                     variant="2023", evidence=evidence)]
    if any(i is None for i in ids):
        return [make("RO.BOOT.APPROVER", "green", CAT, texts,
                     f"Approved by a key that is not Microsoft's (the owner's or the maker's): {names}.",
                     variant="own", evidence=evidence)]
    subject = "; ".join(f"{a.cert.subject_cn}" for a in approvals if a.cert)
    return [make("RO.BOOT.APPROVER", "amber", CAT, texts, f"Approved by a 2011 certificate only: {subject}.",
                 evidence=evidence)]


def _dbx(m: Model, texts: Texts) -> list[Finding]:
    s = m.stores.get("dbx")
    if s is None:
        return []
    hashes, certs_ = len(s.db.entries("sha256")), len(s.certs)
    other = len(s.db.entries()) - hashes - certs_
    expert = f"dbx holds {hashes} revoked hash{'es' if hashes != 1 else ''} and {certs_} revoked certificate(s)"
    if other:
        expert += f", plus {other} entries of other types"
    expert += ". Whether a newer dbx is available is not in the bundle (fwupdmgr get-updates)."
    return [make("RO.DBX", "info", CAT, texts, expert, variant="count",
                 params={"hashes": hashes, "certs": certs_},
                 evidence=[Evidence("revoked hashes", str(hashes), "efivars/dbx"),
                           Evidence("revoked certificates", ", ".join(c.subject_cn for _, c in s.certs) or "none",
                                    "efivars/dbx")])]


def _sbat(m: Model, texts: Texts) -> list[Finding]:
    var = m.vars.get("SbatLevelRT")
    if var is None:
        return []
    from bcic.parsers import sbat
    s = sbat.parse(var.data)
    level = s.version or "unknown"
    rules = [f"{k},{v}" for k, v in s.entries.items() if k != "sbat"]
    expert = f"SbatLevelRT level {level}, {len(rules)} component rule(s): {', '.join(rules) or 'none'}."
    if s.problems:
        expert += " Unreadable lines: " + "; ".join(s.problems) + "."
    text = var.data.decode("utf-8", "replace").strip()
    return [make("RO.SBAT", "info", CAT, texts, expert, params={"level": level},
                 evidence=[Evidence("SbatLevelRT", text, "efivars/SbatLevelRT")])]


def _nvram(m: Model, texts: Texts) -> list[Finding]:
    raw = m.bundle.read("efivars/space.txt")
    if not raw:
        return []
    vals = dict(re.findall(r"(\w+)=(\d+)", raw.decode("ascii", "replace")))
    try:
        total, free, bsize = int(vals["total_blocks"]), int(vals["free_blocks"]), int(vals["block_size"])
    except (KeyError, ValueError):
        return []
    if total == 0:
        return []
    pct = 100 * free / total
    expert = f"Variable store: {free * bsize} of {total * bsize} bytes free ({pct:.0f}%)."
    ev = [Evidence("efivarfs statfs", raw.decode("ascii", "replace").strip(), "efivars/space.txt")]
    if pct < 10:
        return [make("RO.NVRAM", "amber", CAT, texts, expert + " Under 10%: a db or dbx update may not fit.",
                     variant="low", params={"percent": f"{pct:.0f}"}, evidence=ev)]
    return [make("RO.NVRAM", "info", CAT, texts, expert, params={"percent": f"{pct:.0f}"}, evidence=ev)]
