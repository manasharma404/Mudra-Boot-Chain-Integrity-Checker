"""Bundle in, report out: the object every view renders (schema/report.schema.json)."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import struct
from pathlib import Path

from bcic import __version__, agility, bundle, certs, knowledge as kpack, modes, witness
from bcic.checks import encryption, esp, measured, preflight, rollover, secureboot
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
    out += readonly_finding(b, texts)
    return out


def readonly_finding(b: bundle.Bundle, texts: Texts) -> list[Finding]:
    """COL.READONLY: how the collector itself saw the firmware-variable store mounted."""
    raw = b.read("system/efivars-mount.txt")
    if raw is None:
        return []
    opts = raw.decode("ascii", "replace").strip()
    sandbox = str(b.manifest.get("sandbox", "not recorded"))
    ev = [Evidence("efivarfs mount, as the collector saw it", opts, "system/efivars-mount.txt"),
          Evidence("sandbox", sandbox, "manifest.json")]
    if opts.split(",")[0] == "ro":
        return [make("COL.READONLY", "green", "collection", texts,
                     f"The collector saw efivarfs mounted read-only ({opts}). Sandbox: {sandbox}.", evidence=ev)]
    return [make("COL.READONLY", "info", "collection", texts,
                 f"The collector saw efivarfs mounted writable ({opts or 'nothing recorded'}). Sandbox: {sandbox}. "
                 "bcic's code only reads, but the operating system did not enforce it for this capture.",
                 variant="rw", evidence=ev)]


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


def _printable(data: bytes) -> str:
    """Readable text in event data (ASCII or UTF-16LE), or "" when it is binary."""
    for enc in ("utf-16-le", "ascii") if len(data) > 1 and data[1:2] == b"\0" else ("ascii",):
        try:
            text = data.decode(enc).replace("\0", " ").strip()
        except UnicodeDecodeError:
            continue
        if text and all(c.isprintable() and ord(c) < 128 for c in text):   # binary rarely decodes to plain ASCII
            return text[:120]
    return ""


def _n(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _describe(e) -> str:
    """One line on what an event recorded: decoded data first, then the common PCR 0/1 layouts
    (TCG PC Client Platform Firmware Profile), then readable text, else the size of the data."""
    d, data = e.decoded or {}, e.data or b""
    if e.type in (0x80000008, 0x1) and len(data) == 16:   # PLATFORM_FIRMWARE_BLOB, or a POST code holding one
        base, length = struct.unpack("<QQ", data)
        return f"firmware code at 0x{base:x}, {_n(length, 'byte')}"
    if e.type == 0x8000000A and data and len(data) >= 1 + data[0] + 16:   # ..._BLOB2: description, base, length
        n = data[0]
        base, length = struct.unpack_from("<QQ", data, 1 + n)
        return f"firmware code {_printable(data[1:1 + n]) or '(unnamed)'} at 0x{base:x}, {_n(length, 'byte')}"
    if e.type in (0x80000009, 0x8000000B) and len(data) >= 8:   # EV_EFI_HANDOFF_TABLES(2): count first
        return _n(struct.unpack_from("<Q", data)[0], "firmware table") + " handed to the operating system"
    if "variable_name" in d:
        size = _n(len(d.get("variable_data") or b""), "byte")
        if e.type == 0x800000E0:                           # EV_EFI_VARIABLE_AUTHORITY
            return f"approved by an entry in {d['variable_name']} ({size})"
        return f"variable {d['variable_name']} ({size})"
    if d.get("firmware_volume"):
        return "program built into the firmware"
    if d.get("file_path"):
        return f"program {d['file_path']}"
    if "text" in d:                                  # action strings and boot-loader lines; may hold NULs
        return "".join(c if c.isprintable() else " " for c in str(d["text"])).strip()[:200]
    for key, label in (("separator", "separator "), ("startup_locality", "start-up locality ")):
        if key in d:
            return f"{label}{d[key]}"
    if d.get("device_path"):
        return f"program at {d['device_path']}"
    if e.type == 0x3:                                      # EV_NO_ACTION: information only, never extended
        return "log header (not added to the PCR)" if e.index == 0 else "information only (not added to the PCR)"
    text = _printable(data)
    if e.type == 0x8:                                      # EV_S_CRTM_VERSION: often an empty UTF-16 string
        return f"CRTM version {text}" if text else "CRTM version (empty)"
    if text:
        return text
    return f"{_n(len(data), 'byte')} of data" if data else ""


def _events(m: Model) -> list[dict]:
    """Objective 1: every event the firmware recorded in PCRs 0 to 7, in log order."""
    if m.log is None:
        return []
    return [{"index": e.index, "pcr": e.pcr, "type": e.type_name,
             "digests": {bank: d.hex() for bank, d in e.digests.items()},
             "description": _describe(e)} for e in m.log.events if 0 <= e.pcr <= 7]


def _source(b: bundle.Bundle) -> dict:
    man = b.manifest
    src = {"kind": "capture" if b.kind == "tarball" else "bundle", "path": b.path,
           "redacted": bool(man.get("redacted", False))}
    for key, field in (("captured_utc", "created_utc"), ("boot_id", "boot_id")):
        if man.get(field):
            src[key] = str(man[field])
    return src


def history_section(m: Model, texts: Texts, store: Path) -> tuple[dict, list[Finding]]:
    """H2 for this bundle: the chain's state, and what changed since the previous recorded boot."""
    from bcic import history
    from bcic.parsers.eventlog import parse

    problems = history.verify(store)
    recs = [r for r in history.records(store) if isinstance(r.get("seq"), int)]   # skip unreadable ones
    out = {"chain_ok": not problems,
           "records": [{k: r.get(k) for k in ("seq", "boot_id", "captured_utc", "severity", "hash")}
                       for r in recs if isinstance(r.get("seq"), int) and r.get("severity") in ("green", "amber", "red", "info")
                       and isinstance(r.get("hash"), str)],
           "drift": []}
    found: list[Finding] = []
    ev = [Evidence("chain", p, "history") for p in problems] or [Evidence("records", str(len(recs)), "history")]
    if problems:
        first = re.search(r"record (\d+)", problems[0])
        found.append(make("H2.CHAIN", "red", "history", texts, "; ".join(problems),
                          params={"seq": first.group(1) if first else "?"}, evidence=ev))
    else:
        found.append(make("H2.CHAIN", "green", "history", texts,
                          f"{len(recs)} records; every hash and link verifies.", variant="ok", evidence=ev))
    this_boot = str(m.bundle.manifest.get("boot_id", ""))
    this_log = hashlib.sha256(m.bundle.read("eventlog/binary_bios_measurements") or b"").hexdigest()
    earlier = [r for r in recs if r.get("eventlog_sha256") != this_log
               and (this_boot in ("", "redacted", "unknown") or r.get("boot_id") != this_boot)]
    if earlier and m.log is not None:
        prev = earlier[-1]
        data = history.stored_log(store, prev["seq"])
        if data is not None:
            drift = history.diff(parse(data), m.log, texts)
            out["drift"] = [{k: d[k] for k in ("pcr", "change", "explanation", "explained")} for d in drift]
            unexplained = [d for d in drift if not d["explained"]]
            pcrs = sorted({d["pcr"] for d in drift})
            expert = (f"Since record {prev['seq']} ({prev.get('captured_utc', '?')}): "
                      + (f"{len(drift)} change(s) in PCR {', '.join(map(str, pcrs))}; "
                         f"{len(unexplained)} unexplained." if drift else "nothing changed."))
            found.append(make("H2.DRIFT", "info", "history", texts, expert,
                              variant=None if drift else "none",
                              params={"count": len(drift), "unexplained": len(unexplained)},
                              evidence=[Evidence(f"PCR {d['pcr']}", d["change"], "eventlog") for d in drift]))
    return out, found


def prediction_section(m: Model, texts: Texts, name: str, changes: list,
                       replace: dict[str, bytes] | None = None) -> tuple[dict, list[Finding]]:
    """H1: what the update would do to PCR 7, to booting and to TPM-unlocked disks."""
    from bcic import predict as pr
    from bcic.checks.encryption import tpm_volumes

    p = pr.predict(m, name, changes, replace)
    found: list[Finding] = []
    banks = sorted(p.current)
    changed = [b for b in banks if p.current[b] != p.predicted[b]]
    what = "; ".join([f"{v}: {a} added, {d} already present" for v, (a, d) in p.changes.items()]
                     + [f"{v} replaced" for v in p.replaced])
    validated = {True: "the model reproduced this boot's logged approver", False: "the model did NOT reproduce this boot's logged approver",
                 None: "no boot program on the ESP to check the model against"}[p.model_matches_log]
    model = f"{pr.MODEL}; {validated}"
    ev = [Evidence(f"PCR 7 {b}", f"now {p.current[b].hex()} predicted {p.predicted[b].hex()}", "prediction") for b in banks]
    expert = (f"{name} ({what or 'no variable changes'}). PCR 7 " + ("changes in " + ", ".join(changed) if changed else "stays the same")
              + f". {model}." + (" " + " ".join(p.notes) if p.notes else ""))
    found.append(make("H1.PCR7", "info", "prediction", texts, expert, variant=None if changed else "same",
                      params={"update": name}, evidence=ev))

    replaced = " (replaced since boot: the next boot loads it)"
    blocked = [g for g in p.programs if not g.after[0]]
    boot_ev = [Evidence(g.name + (replaced if g.replaced else ""), f"now: {g.now[1].label if g.now[1] else g.now[2]}; after: "
                        f"{g.after[1].label if g.after[0] and g.after[1] else g.after[2]}", "prediction") for g in p.programs]
    boot_ev += [Evidence(n, "not checked: " + why, "eventlog PCR 4") for n, why in p.unchecked]
    skipped = (" Not checked: " + "; ".join(f"{n} ({why})" for n, why in p.unchecked) + ".") if p.unchecked else ""
    if p.secure_boot is False:
        found.append(make("H1.BOOT", "info", "prediction", texts,
                          "Secure Boot was off at this boot, so the firmware checks no boot program and this update "
                          "cannot block start-up.", variant="sboff", evidence=boot_ev))
    elif blocked:
        found.append(make("H1.BOOT", "red", "prediction", texts,
                          "Would no longer be approved: " + "; ".join(f"{g.name} ({g.after[2]})" for g in blocked) + "." + skipped,
                          params={"name": ", ".join(g.name for g in blocked)}, evidence=boot_ev))
    elif p.programs and not p.unchecked:
        builtin = sum(g.firmware for g in p.programs)
        found.append(make("H1.BOOT", "green", "prediction", texts,
                          f"Every boot program PCR 4 recorded stays approved ({len(p.programs) - builtin})"
                          + (", counting the kernel that replaced the booted one" if any(g.replaced for g in p.programs) else "")
                          + (f"; {builtin} built into the firmware always run" if builtin else "") + ".",
                          variant="ok", evidence=boot_ev))
    elif p.programs:
        found.append(make("H1.BOOT", "info", "prediction", texts,
                          f"{len(p.programs)} boot program(s) stay approved." + skipped, variant="partial",
                          params={"checked": len(p.programs), "unchecked": len(p.unchecked)}, evidence=boot_ev))
    else:
        found.append(make("H1.BOOT", "info", "prediction", texts,
                          "No boot program from this boot could be modelled." + skipped, variant="unknown", evidence=boot_ev))

    luks = []
    for dev, toks in tpm_volumes(m).items():
        pcrs = sorted({p_ for t in toks for p_ in t["pcrs"]})
        luks.append({"device": dev, "pcrs": pcrs, "affected": bool(changed) and 7 in pcrs})
    hit = [v["device"] for v in luks if v["affected"]]
    if hit:
        found.append(make("H1.LUKS", "amber", "prediction", texts,
                          f"{', '.join(hit)} unlock with the TPM using PCR 7, which this update changes.",
                          params={"volumes": hit}))
    section = {"update": name, "model": model,
               "pcr7": [{"bank": b, "current": p.current[b].hex(), "predicted": p.predicted[b].hex()} for b in banks],
               "boot": [] if p.secure_boot is False else
                       [{"name": g.name, "approved_by_now": g.now[1].label if g.now[0] and g.now[1] else None,
                         "approved_by_after": g.after[1].label if g.after[0] and g.after[1] else None,
                         "boots": g.after[0], **({"note": replaced.strip(" ()")} if g.replaced else
                                                 {"note": pr.BUILT_IN} if g.firmware else {})} for g in p.programs],
               "unchecked": [] if p.secure_boot is False else [{"name": n, "reason": why} for n, why in p.unchecked],
               "luks": luks}
    return section, found


def attestation_section(m: Model, texts: Texts, qdir: Path, nonce: bytes) -> tuple[dict, list[Finding], witness.Witness]:
    """H3-lite: the quote in QDIR, checked against the nonce and against this bundle's event log."""
    from bcic import attest

    res = attest.verify(Path(qdir), nonce, m.replay)
    a = res.attest
    ev = [Evidence("attestation key", f"sha256 {res.ak_sha256[:32]}...", "ak.pem"),
          Evidence("quoted PCR digest", res.quoted_digest or "none", "quote.msg"),
          Evidence("nonce", "matches the challenge" if res.fresh else "does not match", "quote.msg")]
    if a and a.magic_ok:
        ev.append(Evidence("TPM clock", f"reset count {a.reset_count}, restart count {a.restart_count}", "quote.msg"))
    if res.cross_check:
        ev.append(Evidence("cross-check", res.cross_check, "tpm2_checkquote"))
    found = []
    quote_ok = res.signed and res.fresh and res.selection_ok
    found.append(make("AT.QUOTE", "green" if quote_ok else "red", "attestation", texts,
                      "; ".join(res.notes) + ".", variant=None if quote_ok else "bad", evidence=ev))
    if res.replay_ok is not None:
        found.append(make("AT.REPLAY", "green" if res.replay_ok else "red", "attestation", texts,
                          f"PCRs 0-7 ({res.bank}) replayed from this bundle's event log hash to "
                          f"{res.replayed_digest or 'nothing'}; the TPM signed {res.quoted_digest or 'nothing'}."
                          + ("" if res.replayed_digest else f" {res.notes[-1].capitalize()}."),
                          variant=None if res.replay_ok else "bad",
                          evidence=[Evidence("replayed", res.replayed_digest or "-", "eventlog"),
                                    Evidence("quoted", res.quoted_digest or "-", "quote.msg")]))
    found.append(make("AT.KEY", "info", "attestation", texts,
                      "The attestation key was made by this TPM for this quote, but it is not chained to the "
                      "TPM maker's endorsement certificate, so a fully faked software TPM is not ruled out."))
    w = witness.Witness("W9", "The boot record came from this machine's TPM", res.ok if quote_ok else False, [
        {"name": "TPM quote (signed, fresh)", "value": f"PCR digest {res.quoted_digest[:16]}" if res.quoted_digest else "unreadable", "when": "now"},
        {"name": "Event log replay", "value": f"PCR digest {res.replayed_digest[:16]}" if res.replayed_digest else "not compared", "when": "boot"}],
        "AT.REPLAY" if quote_ok else "AT.QUOTE")
    section = {"bank": res.bank, "signature": res.signed, "fresh": res.fresh, "pcrs_selected": res.selection_ok,
               "replay": res.replay_ok, "quoted_digest": res.quoted_digest, "replayed_digest": res.replayed_digest,
               "ak_sha256": res.ak_sha256, "verified": res.ok}
    return section, found, w


def _pack_finding(texts: Texts) -> Finding:
    """KN.PACK: the facts bcic compares against are the ones its maintainers signed."""
    pack = kpack.active()
    where = "shipped with bcic" if pack.path == kpack.SHIPPED else f"from {pack.path}"
    if pack.valid:
        return make("KN.PACK", "green", "collection", texts,
                    f"Knowledge pack {pack.version} ({where}): signature and every file hash verify.",
                    evidence=[Evidence("pack", f"{pack.version}, Ed25519 key {kpack.PUBLIC_KEY[:16]}...", "knowledge/MANIFEST.sig")])
    return make("KN.PACK", "red", "collection", texts,
                f"Knowledge pack ({where}) does not verify: " + "; ".join(pack.problems[:5]) + ".",
                variant="invalid", evidence=[Evidence("problem", p, "knowledge/") for p in pack.problems[:10]])


def analyse(path: str | Path, texts: Texts | None = None,
            knowledge: certs.Knowledge | None = None, history_dir: Path | None = None,
            prediction: tuple | None = None, attestation: tuple | None = None) -> tuple[dict, int]:
    """prediction: (name, changes) or (name, changes, replace), as prediction_section takes them.
    attestation: (quote folder, nonce bytes), checked against this bundle (H3-lite)."""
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
        report["outcome"] = "unreadable"
        report["modes"] = modes.texts_for(report, "unreadable", texts)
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
    found += preflight.check(m, texts)
    found.append(_pack_finding(texts))
    agility_report, found_a = agility.analyse(m, texts)
    found += found_a
    found = merge_quirks(found)
    if history_dir is not None:
        report["history"], found_h = history_section(m, texts, Path(history_dir))
        found += found_h
    if prediction is not None and m.log is not None:
        report["prediction"], found_p = prediction_section(m, texts, *prediction)
        found += found_p
    if attestation is not None:
        report["attestation"], found_t, w9 = attestation_section(m, texts, *attestation)
        found += found_t
        witnesses.append(w9)
    report["machine"] = _machine(m)
    report["verdict"] = verdict(found, texts)
    report["findings"] = [f.to_dict() for f in found]
    report["pcrs"] = _pcrs(m)
    report["events"] = _events(m)
    report["witnesses"] = [w.to_dict() for w in witnesses]
    report["inventory"] = _inventory(m)
    if "KEK" in m.stores or "db" in m.stores:
        report["readiness"] = rollover.readiness(m)
    report["agility"] = agility_report
    report["preflight"] = preflight.preflight(
        found, sorted(d for d, toks in encryption.tpm_volumes(m).items() if any(7 in t["pcrs"] for t in toks)))
    pack = kpack.active()
    report["knowledge"] = {"microsoft-certs.json": knowledge.generated,
                           "nist-ir8547.json": agility.load_nist()["generated"],
                           "pack": pack.version or "unsigned", "signature": "valid" if pack.valid else "invalid"}
    report["outcome"] = modes.outcome(found)
    report["modes"] = modes.texts_for(report, report["outcome"], texts)
    return report, EXIT[report["verdict"]["severity"]]
