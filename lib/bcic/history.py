"""H2: a tamper-evident record of every boot, and an explainer for what changed between two boots.

Each boot is one record, `NNNNNN.json`, next to a copy of that boot's event log (`.eventlog`) and its
report (`.report.json`). A record holds the SHA-256 of both, the PCR values, the previous record's
hash (`prev`) and its own `hash` = SHA-256 of the record's canonical JSON without `hash`. Editing,
deleting or reordering any record, or editing a stored log or report, breaks the chain at that
record, and `verify` names it.

Honest limit: root can rewrite the whole chain consistently, and removing the newest record leaves
a valid shorter chain. Anchoring the newest hash with a TPM quote (H3) is the stretch fix.

Drift: two boots' event logs are aligned PCR by PCR, event by event (by type and what the event
names), and each difference is explained with the rule table from docs/ARCHITECTURE.md. A change no
rule explains is listed as unexplained, never hidden.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from pathlib import Path

from bcic.parsers import eventlog as ev
from bcic.parsers.eventlog import EventLog

ZERO = "0" * 64
NAME = re.compile(r"^(\d{6})\.json$")


def default_store() -> Path:
    system = Path("/var/lib/bcic/history")
    if system.is_dir():
        return system
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "bcic" / "history"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(rec: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in rec.items() if k != "hash"})).hexdigest()


def _files(store: Path) -> list[tuple[int, Path]]:
    if not store.is_dir():
        return []
    out = [(int(m.group(1)), p) for p in store.iterdir() if (m := NAME.match(p.name))]
    return sorted(out)


def records(store: Path) -> list[dict]:
    out = []
    for _, p in _files(store):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def verify(store: Path) -> list[str]:
    """Problems in the chain, first broken record first; [] when it verifies."""
    problems: list[str] = []
    prev = ZERO
    for i, (num, p) in enumerate(_files(store), 1):
        where = f"record {num} ({p.name})"
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            assert isinstance(rec, dict)
        except (ValueError, OSError, AssertionError):
            problems.append(f"{where}: unreadable")
            prev = None
            continue
        if num != i:
            problems.append(f"{where}: expected record {i} here; a record before it is missing")
        if rec.get("seq") != num:
            problems.append(f"{where}: holds record {rec.get('seq')}; records were reordered or replaced")
        if rec.get("hash") != record_hash(rec):
            problems.append(f"{where}: its contents do not match its hash; it was edited")
        if prev is not None and rec.get("prev") != prev:
            problems.append(f"{where}: does not point to the record before it; the chain is broken here")
        for suffix, key, what in ((".eventlog", "eventlog_sha256", "event log"), (".report.json", "report_sha256", "report")):
            f = p.with_name(f"{num:06d}{suffix}")
            if not f.exists():
                problems.append(f"{where}: stored {what} is missing")
            elif hashlib.sha256(f.read_bytes()).hexdigest() != rec.get(key):
                problems.append(f"{where}: stored {what} was changed")
        prev = rec.get("hash")
    return problems


def add(store: Path, bundle_path: Path) -> dict:
    """Record one boot (a bundle). The same boot is recorded once."""
    from bcic import bundle
    from bcic.report import analyse

    b = bundle.load(bundle_path)
    log = b.read("eventlog/binary_bios_measurements") or b""
    log_sha = hashlib.sha256(log).hexdigest()
    boot_id = str(b.manifest.get("boot_id", "unknown"))
    captured = str(b.manifest.get("created_utc", ""))
    existing = records(store)
    real_id = boot_id not in ("redacted", "unknown", "")
    for rec in existing:
        # A real boot ID decides; redacted captures fall back to "same log, same capture time".
        same = (rec.get("boot_id") == boot_id) if real_id else \
            (rec.get("eventlog_sha256") == log_sha and rec.get("captured_utc") == captured)
        if same:
            return rec
    report, _ = analyse(bundle_path)
    report_bytes = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    seq = (existing[-1]["seq"] + 1) if existing else 1
    pcrs = {bank: {str(i): v.hex() for i, v in sorted(vals.items()) if i < 16} for bank, vals in b.pcrs().items()}
    rec = {"seq": seq, "boot_id": boot_id, "captured_utc": captured,
           "severity": report["verdict"]["severity"], "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
           "eventlog_sha256": log_sha, "pcrs": pcrs, "prev": existing[-1]["hash"] if existing else ZERO}
    rec["hash"] = record_hash(rec)
    store.mkdir(parents=True, exist_ok=True)
    (store / f"{seq:06d}.eventlog").write_bytes(log)
    (store / f"{seq:06d}.report.json").write_bytes(report_bytes)
    (store / f"{seq:06d}.json").write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
    return rec


def stored_log(store: Path, seq: int) -> bytes | None:
    p = store / f"{seq:06d}.eventlog"
    return p.read_bytes() if p.exists() else None


# --- drift --------------------------------------------------------------------------------------------

FIRMWARE_TYPES = {ev.EV_S_CRTM_VERSION, ev.EV_S_CRTM_CONTENTS, ev.EV_EFI_PLATFORM_FIRMWARE_BLOB,
                  ev.EV_EFI_PLATFORM_FIRMWARE_BLOB2, ev.EV_POST_CODE, ev.EV_EFI_HCRTM_EVENT,
                  ev.EV_NONHOST_CODE, ev.EV_NONHOST_CONFIG, ev.EV_NONHOST_INFO}
POLICY = {"PK", "KEK", "db", "dbx", "dbt", "dbr"}


def describe(e) -> str:
    d = e.decoded
    return (d.get("variable_name") or d.get("file_path") or (d.get("text") or "").strip("\0 \n")[:80]
            or ("separator" if e.type == ev.EV_SEPARATOR else ""))


def classify(pcr: int, e) -> str | None:
    t, name = e.type, e.decoded.get("variable_name", "")
    text = (e.decoded.get("text") or "").strip("\0")
    if pcr == 0 and t in FIRMWARE_TYPES:
        return "FIRMWARE"
    if pcr == 1 and t in (ev.EV_EFI_VARIABLE_BOOT, ev.EV_EFI_VARIABLE_BOOT2) and re.fullmatch(r"BootOrder|Boot[0-9A-Fa-f]{4}", name):
        return "BOOTMENU"
    if pcr == 1 and t in (ev.EV_EFI_VARIABLE_DRIVER_CONFIG, ev.EV_EFI_HANDOFF_TABLES, ev.EV_EFI_HANDOFF_TABLES2,
                          ev.EV_PLATFORM_CONFIG_FLAGS, ev.EV_EFI_VARIABLE_BOOT, ev.EV_EFI_VARIABLE_BOOT2):
        return "FWCONFIG"
    if pcr == 2 and t in (ev.EV_EFI_BOOT_SERVICES_DRIVER, ev.EV_EFI_RUNTIME_SERVICES_DRIVER, ev.EV_EFI_PLATFORM_FIRMWARE_BLOB,
                          ev.EV_EFI_PLATFORM_FIRMWARE_BLOB2):
        return "OPTIONROM"
    if pcr == 4 and t in (ev.EV_EFI_BOOT_SERVICES_APPLICATION, ev.EV_EFI_BOOT_SERVICES_DRIVER):
        return "BOOTLOADER"
    if pcr == 5 and t == ev.EV_EFI_GPT_EVENT:
        return "PARTITIONS"
    if pcr == 7 and t == ev.EV_EFI_VARIABLE_DRIVER_CONFIG and name in POLICY:
        return "SBDB"
    if pcr == 7 and t == ev.EV_EFI_VARIABLE_DRIVER_CONFIG and name in ("SecureBoot", "DeployedMode", "AuditMode"):
        return "SBSTATE"
    if pcr == 7 and t == ev.EV_EFI_VARIABLE_AUTHORITY:
        return "APPROVER"
    if pcr == 8 and t == ev.EV_IPL:
        return "GRUBCMD"
    if pcr == 9 and t == ev.EV_IPL:
        return "GRUBFILES"
    if pcr == 14 and t == ev.EV_IPL and text.startswith("Mok"):
        return "MOK"
    return None


def _by_pcr(log: EventLog) -> dict[int, list]:
    out: dict[int, list] = {}
    for e in log.events:
        if e.type != ev.EV_NO_ACTION:
            out.setdefault(e.pcr, []).append(e)
    return out


def diff(before: EventLog, after: EventLog, texts=None) -> list[dict]:
    """Every event-level difference between two boots, PCR by PCR, with its explanation."""
    if texts is None:
        from bcic.findings import load_texts
        texts = load_texts()
    a, b = _by_pcr(before), _by_pcr(after)
    out: list[dict] = []
    for pcr in sorted(set(a) | set(b)):
        ea, eb = a.get(pcr, []), b.get(pcr, [])
        ka = [(e.type, describe(e)) for e in ea]
        kb = [(e.type, describe(e)) for e in eb]
        changes: list[tuple[str, object]] = []
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, ka, kb, autojunk=False).get_opcodes():
            if op == "equal":
                changes += [("changed", y) for x, y in zip(ea[i1:i2], eb[j1:j2]) if x.digests != y.digests]
            elif op == "replace":
                pairs = min(i2 - i1, j2 - j1)
                changes += [("changed", eb[j1 + k]) for k in range(pairs)]
                changes += [("removed", x) for x in ea[i1 + pairs:i2]] + [("added", y) for y in eb[j1 + pairs:j2]]
            elif op == "delete":
                changes += [("removed", x) for x in ea[i1:i2]]
            elif op == "insert":
                changes += [("added", y) for y in eb[j1:j2]]
        for kind, e in changes:
            rule = classify(pcr, e)
            what = describe(e) or e.type_name
            w = texts.get("DRIFT", rule or "UNEXPLAINED", {"what": what, "pcr": pcr})
            out.append({"pcr": pcr, "kind": kind, "rule": rule or "UNEXPLAINED",
                        "change": f"{e.type_name} {what}: {kind}".replace(f"{e.type_name} {e.type_name}", e.type_name),
                        "explanation": w.plain or f"PCR {pcr}: {e.type_name} {kind}", "explained": rule is not None})
    return out
