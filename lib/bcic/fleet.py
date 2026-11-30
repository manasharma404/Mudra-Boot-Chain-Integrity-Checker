"""bcic fleet REPORT.json...: one row per machine, one column per readiness item and witness.

The reports are bcic's own JSON (`bcic analyse --json`), so this only reads and lines them up: a
person looking after several machines sees at a glance which still need the 2023 certificates and
where two witnesses disagree. Exit code: the worst verdict among the machines (3 if none could be read).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RANK = {"green": 0, "amber": 1, "red": 2}


def table(reports: list[tuple[str, dict]]) -> tuple[list[str], list[list[str]]]:
    """(name, report) pairs -> header and rows."""
    ready = list(dict.fromkeys(i["id"] for _, r in reports for i in r.get("readiness") or []))
    wits = sorted({w["id"] for _, r in reports for w in r.get("witnesses") or []})
    head = ["machine", "report", "verdict", "secure boot", *ready, *wits, "captured"]
    rows = []
    for name, r in reports:
        m = r.get("machine") or {}
        found = {f["id"]: f["severity"] for f in r.get("findings", [])}
        have = {i["id"]: i.get("present") for i in r.get("readiness") or []}
        agree = {w["id"]: w.get("agree") for w in r.get("witnesses") or []}
        sb = found.get("SB.STATE")
        rows.append([" ".join(x for x in (m.get("vendor"), m.get("product")) if x) or "unknown", name,
                     r["verdict"]["severity"],
                     "-" if sb is None else ("on" if sb == "green" else "not on"),
                     *[{True: "yes", False: "MISSING"}.get(have.get(i), "-") for i in ready],
                     *[{True: "agree", False: "DIFFER"}.get(agree.get(w), "-") for w in wits],
                     (r.get("source") or {}).get("captured_utc") or r.get("generated_utc", "")])
    return head, rows


def render(head: list[str], rows: list[list[str]], tsv: bool) -> str:
    if tsv:
        return "\n".join("\t".join(r) for r in [head, *rows]) + "\n"
    widths = [max(len(r[i]) for r in [head, *rows]) for i in range(len(head))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in [head, *rows]) + "\n"


def fleet_cmd(args: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="bcic fleet", description="One table across many machines' reports.")
    p.add_argument("reports", nargs="+", help="reports written by bcic analyse --json")
    p.add_argument("--tsv", action="store_true", help="tab-separated, for a spreadsheet")
    p.add_argument("-o", dest="output", help="write to FILE instead of the terminal")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 64
    loaded = []
    for path in opts.reports:
        try:
            report = json.loads(Path(path).read_text(encoding="utf-8"))
            report["verdict"]["severity"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"bcic fleet: skipped {path}: not a bcic report ({exc.__class__.__name__})", file=sys.stderr)
            continue
        loaded.append((Path(path).name, report))
    if not loaded:
        return 3
    text = render(*table(loaded), opts.tsv)
    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return max(RANK.get(r["verdict"]["severity"], 0) for _, r in loaded)
