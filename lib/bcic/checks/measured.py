"""MB.* findings: the firmware's boot record and its replay (docs/FINDINGS.md)."""

from __future__ import annotations

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model
from bcic.parsers.eventlog import EV_SEPARATOR

CAT = "measured"
REFS = ["TCG PC Client Platform Firmware Profile Specification"]


def check(m: Model, texts: Texts) -> list[Finding]:
    if m.bundle.manifest.get("efi") is False:
        return []
    if m.log is None or not m.log.events:
        why = "not in the bundle" if m.log is None else "; ".join(m.log.problems) or "no events"
        return [make("MB.LOG", "red", CAT, texts, f"Event log unreadable: {why}.", variant="missing")]
    out = [_log(m, texts)]
    out += _replay(m, texts)
    out += _separators(m, texts)
    if m.log.notes:
        out.append(make("MB.QUIRK", "info", CAT, texts, "Odd event data: " + "; ".join(m.log.notes) + ".",
                        evidence=[Evidence("event", n, "eventlog") for n in m.log.notes]))
    unknown = sorted({e.type for e in m.log.events if e.type_name.startswith("EV_UNKNOWN_")})
    if unknown:
        counts = {t: sum(e.type == t for e in m.log.events) for t in unknown}
        out.append(make("MB.UNKNOWN", "info", CAT, texts,
                        "Event types not in the TCG list we decode: "
                        + ", ".join(f"0x{t:08x} ({n}x)" for t, n in counts.items())
                        + ". They are still replayed.", refs=REFS))
    return out


def _log(m: Model, texts: Texts) -> Finding:
    log = m.log
    banks = ", ".join(a.name for a in log.algorithms)
    expert = f"{log.format} log, banks {banks}, {len(log.events)} events"
    if log.problems:
        expert += "; " + "; ".join(log.problems)
    if log.notes:
        expert += f"; {len(log.notes)} event(s) with odd data"
    return make("MB.LOG", "info", CAT, texts, expert + ".",
                evidence=[Evidence("format", log.format, "eventlog"), Evidence("banks", banks, "eventlog"),
                          Evidence("events", str(len(log.events)), "eventlog")], refs=REFS)


def _replay(m: Model, texts: Texts) -> list[Finding]:
    if not m.actual_pcrs:
        return [make("MB.REPLAY", "info", CAT, texts, "No PCR values in the bundle: the replay was not compared.",
                     variant="nopcrs", witnesses=["W3"])]
    low = [r for r in m.pcr_rows if r.pcr < 8]
    bad = [r for r in low if r.status != "match"]
    later = sorted({r.pcr for r in m.pcr_rows if r.status == "extended-after-boot"})
    banks = sorted({r.bank for r in low})
    unchecked_banks = sorted(set(m.replay.pcrs) - set(m.actual_pcrs))
    evidence = [Evidence(f"PCR {r.pcr} {r.bank}", f"tpm {r.actual.hex()} replay {(r.expected or b'').hex()}", "pcrs")
                for r in (bad or low)]
    tail = ""
    if later:
        tail += f" PCRs {', '.join(map(str, later))} were extended after boot and are not checked."
    if unchecked_banks:
        tail += f" Log bank(s) {', '.join(unchecked_banks)} have no TPM values to compare."
    if bad:
        which = ", ".join(f"PCR {r.pcr} ({r.bank}: {r.status})" for r in bad)
        return [make("MB.REPLAY", "red", CAT, texts, f"Replay differs from the TPM: {which}.{tail}",
                     variant="mismatch", evidence=evidence, witnesses=["W3"], refs=REFS)]
    if not low:
        return [make("MB.REPLAY", "info", CAT, texts, "No PCR bank shared by the log and the TPM." + tail,
                     variant="nopcrs", witnesses=["W3"])]
    return [make("MB.REPLAY", "green", CAT, texts,
                 f"PCRs 0-7 replay exactly in {', '.join(banks)}.{tail}",
                 evidence=evidence, witnesses=["W3"], refs=REFS)]


def _separators(m: Model, texts: Texts) -> list[Finding]:
    bad = [e for e in m.log.events if e.type == EV_SEPARATOR and e.pcr < 8 and e.decoded.get("separator", 0) != 0]
    if not bad:
        return []
    which = ", ".join(f"PCR {e.pcr} = 0x{e.decoded['separator']:08x} (event {e.index})" for e in bad)
    return [make("MB.SEPARATOR", "red", CAT, texts, f"Error separator: {which}.",
                 evidence=[Evidence(f"event {e.index}", e.data.hex(), "eventlog") for e in bad], refs=REFS)]
