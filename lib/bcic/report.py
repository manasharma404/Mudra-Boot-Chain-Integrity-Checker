"""Bundle in, report out: the object every view renders (schema/report.schema.json)."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

from bcic import __version__, agility, bundle, certs, witness
from bcic.checks import encryption, esp, measured, rollover, secureboot
from bcic.findings import Evidence, Finding, Texts, load_texts, make, verdict
from bcic.model import Model, build

EXIT = {"green": 0, "amber": 1, "red": 2}
EXIT_COULD_NOT_ANALYSE = 3
PCR_STATUS = {"match": ("match", None), "mismatch": ("mismatch", None),
              "extended-after-boot": ("not_checked", "extended after boot"),
              "not-checked": ("not_checked", "not a boot PCR"),
              "bank-not-in-log": ("absent", "bank not in the event log")}


def collection_findings(b: bundle.Bundle, texts: Texts) -> list[Finding]:
    out = []
    for i in b.issues:
        variant = "skipped" if i.id == "COL.BUNDLE" and i.severity == "amber" else None
        evidence = [Evidence(k, ", ".join(v) if isinstance(v, list) else str(v), "bundle")
                    for k, v in i.params.items() if v not in ([], "")]
        out.append(make(i.id, i.severity, "collection", texts, i.expert, variant=variant,
                        params=i.params, evidence=evidence))
    return out


def merge_quirks(found: list[Finding]) -> list[Finding]:
    """Event-data notes and digest quirks come from two places; show one MB.QUIRK."""
    quirks = [f for f in found if f.id == "MB.QUIRK"]
    if len(quirks) < 2:
        return found
    first = quirks[0]
    first.expert = " ".join(q.expert for q in quirks)
    first.evidence = [e for q in quirks for e in q.evidence]
    return [f for f in found if f.id != "MB.QUIRK" or f is first]


def _cert(entry, info: certs.CertInfo) -> dict:
    return {"subject": info.subject_cn or info.subject or "(unreadable)", "issuer": info.issuer_cn or info.issuer,
            "sha256": info.sha256, "not_after": info.not_after, "key": info.key,
            "known_as": info.known_id, "owner": entry.owner, "test_key": info.is_test_key}


def _inventory(m: Model) -> dict:
    inv: dict = {}
    for name in ("PK", "KEK", "db"):
        if name in m.stores:
            inv[name] = [_cert(e, c) for e, c in m.stores[name].certs]
    if "db" in m.stores:
        inv["db_hashes"] = len(m.stores["db"].db.entries("sha256"))
    if "dbx" in m.stores:
        s = m.stores["dbx"]
        inv["dbx"] = {"certs": [_cert(e, c) for e, c in s.certs], "hashes": len(s.db.entries("sha256"))}
    if "MokListRT" in m.stores:
        inv["MokList"] = [_cert(e, c) for e, c in m.stores["MokListRT"].certs]
    return inv


def _machine(m: Model) -> dict:
    d, out = m.dmi, {}
    for key, src in (("vendor", "sys_vendor"), ("product", "product_name"), ("firmware_vendor", "bios_vendor"),
                     ("firmware_version", "bios_version"), ("firmware_date", "bios_date")):
        if d.get(src):
            out[key] = d[src]
    if m.os_release.get("PRETTY_NAME"):
        out["os"] = m.os_release["PRETTY_NAME"]
    if m.bundle.manifest.get("kernel"):
        out["kernel"] = str(m.bundle.manifest["kernel"])
    tpm: dict = {}
    raw = (m.bundle.read("tpm/getcap-properties-fixed.txt") or b"").decode("utf-8", "replace")
    if mm := re.search(r'TPM2_PT_MANUFACTURER:\s*\n\s*raw:.*\n\s*value:\s*"([^"]*)"', raw):
        tpm["manufacturer"] = mm.group(1)
    if m.actual_pcrs:
        tpm["banks"] = sorted(m.actual_pcrs)
    if tpm:
        out["tpm"] = tpm
    return out


def _pcrs(m: Model) -> list[dict]:
    rows = []
    for r in m.pcr_rows:
        status, note = PCR_STATUS[r.status]
        row = {"index": r.pcr, "bank": r.bank, "actual": r.actual.hex(),
               "replayed": r.expected.hex() if r.expected is not None else None, "status": status}
        if note:
            row["note"] = note
        rows.append(row)
    return rows


def _source(b: bundle.Bundle) -> dict:
    man = b.manifest
    src = {"kind": "capture" if b.kind == "tarball" else "bundle", "path": b.path,
           "redacted": bool(man.get("redacted", False))}
    for key, field in (("captured_utc", "created_utc"), ("boot_id", "boot_id")):
        if man.get(field):
            src[key] = str(man[field])
    return src


def analyse(path: str | Path, texts: Texts | None = None,
            knowledge: certs.Knowledge | None = None) -> tuple[dict, int]:
    texts = texts or load_texts()
    knowledge = knowledge or certs.load_knowledge()
    b = bundle.load(path)
    found = collection_findings(b, texts)
    report = {"schema_version": "1.0", "tool": {"name": "bcic", "version": __version__},
              "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "source": _source(b)}
    if b.fatal:
        report["verdict"] = verdict(found, texts, "unreadable")
        report["findings"] = [f.to_dict() for f in found]
        return report, EXIT_COULD_NOT_ANALYSE

    m = build(b, knowledge)
    found += secureboot.check(m, texts)
    found += measured.check(m, texts)
    found += rollover.check(m, texts)
    found += esp.check(m, texts)
    witnesses, found_w = witness.evaluate(m, texts, found)
    found += found_w
    w2 = next((w for w in witnesses if w.id == "W2"), None)
    found += encryption.check(m, texts, policy_changed=bool(w2 and w2.agree is False))
    agility_report, found_a = agility.analyse(m, texts)
    found += found_a
    found = merge_quirks(found)
    report["machine"] = _machine(m)
    report["verdict"] = verdict(found, texts)
    report["findings"] = [f.to_dict() for f in found]
    report["pcrs"] = _pcrs(m)
    report["witnesses"] = [w.to_dict() for w in witnesses]
    report["inventory"] = _inventory(m)
    if "KEK" in m.stores or "db" in m.stores:
        report["readiness"] = rollover.readiness(m)
    report["agility"] = agility_report
    report["knowledge"] = {"microsoft-certs.json": knowledge.generated,
                           "nist-ir8547.json": agility.load_nist()["generated"]}
    return report, EXIT[report["verdict"]["severity"]]
