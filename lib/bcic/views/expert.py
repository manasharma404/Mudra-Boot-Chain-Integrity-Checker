"""Expert view: every finding's facts and evidence, the PCR replay table, the event log for
PCRs 0 to 7, the key stores."""

from __future__ import annotations

ORDER = {"red": 0, "amber": 1, "green": 2, "info": 3}


def render(report: dict) -> str:
    v, src = report["verdict"], report["source"]
    out = [f"bcic {report['tool']['version']}  verdict: {v['severity']}  ({v['expert']})",
           f"source: {src['kind']} {src.get('path', '')}  captured {src.get('captured_utc', '?')}  "
           f"redacted={src['redacted']}"]
    mach = report.get("machine", {})
    if mach:
        out.append("machine: " + "; ".join(f"{k}={v}" for k, v in mach.items() if not isinstance(v, dict))
                   + (f"; tpm={mach['tpm']}" if "tpm" in mach else ""))
    counts = v["counts"]
    out += [f"counts: {counts['red']} red, {counts['amber']} amber, {counts['green']} green, {counts['info']} info", ""]

    out.append("FINDINGS")
    for f in sorted(report["findings"], key=lambda f: ORDER[f["severity"]]):
        out.append(f"  {f['severity']:<5}  {f['id']:<16} {f['expert']}")
        for e in f["evidence"]:
            src_ = f"  [{e['source']}]" if e.get("source") else ""
            out.append(f"         {e['label']}: {e['value']}{src_}")
        if f.get("witnesses"):
            out.append(f"         witnesses: {', '.join(f['witnesses'])}")

    if report.get("pcrs"):
        out += ["", "PCR REPLAY (tpm = value read from the TPM, replay = recomputed from the event log)"]
        for r in report["pcrs"]:
            note = f"  ({r['note']})" if r.get("note") else ""
            out.append(f"  {r['bank']:<7} PCR {r['index']:>2}  {r['status']:<11} tpm    {r['actual']}{note}")
            if r.get("replayed") and r["replayed"] != r["actual"]:
                out.append(f"  {'':<7} {'':<6}  {'':<11} replay {r['replayed']}")

    if report.get("events"):
        out += ["", "EVENT LOG, PCRs 0-7 (what the firmware measured, in order; digest in the first bank)"]
        for e in report["events"]:
            bank, digest = next(iter(sorted((e.get("digests") or {}).items())), ("", ""))
            out.append(f"  #{e['index']:<4} PCR {e['pcr']}  {e['type']:<36} {e.get('description', '')}")
            if digest:
                out.append(f"  {'':<14}{bank} {digest}")

    inv = report.get("inventory") or {}
    if inv:
        out += ["", "KEY STORES"]
        for name in ("PK", "KEK", "db"):
            for c in inv.get(name, []):
                known = f"  = {c['known_as']}" if c.get("known_as") else ""
                test = "  TEST KEY" if c.get("test_key") else ""
                out.append(f"  {name:<4} {c['subject']}  ({c.get('key', '?')}, until {c.get('not_after', '?')}){known}{test}")
        if "db_hashes" in inv:
            out.append(f"  db   {inv['db_hashes']} SHA-256 hashes")
        if "dbx" in inv:
            out.append(f"  dbx  {inv['dbx']['hashes']} revoked hashes, "
                       f"{len(inv['dbx']['certs'])} revoked certificates: "
                       + ", ".join(c["subject"] for c in inv["dbx"]["certs"]))
    return "\n".join(out) + "\n"
