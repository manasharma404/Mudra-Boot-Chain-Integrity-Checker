"""Plain view: one verdict, what it means, what to do. Renders the report; computes nothing."""

from __future__ import annotations

import textwrap

WORD = {"red": "Problem", "amber": "Needs attention", "green": "OK", "info": "Info"}
ORDER = {"red": 0, "amber": 1, "green": 2, "info": 3}


def _wrap(text: str, indent: str = "") -> str:
    return textwrap.fill(text, 88, initial_indent=indent, subsequent_indent=indent)


def render(report: dict) -> str:
    v = report["verdict"]
    out = [f"{WORD[v['severity']]}: {v['title']}", "", _wrap(v["plain"])]
    findings = sorted(report["findings"], key=lambda f: ORDER[f["severity"]])
    steps = [s for f in findings if f["severity"] in ("red", "amber") for s in f["fix"]]
    if steps:
        out += ["", "What to do:"]
        out += [_wrap(f"{n}. {s}", "  ") for n, s in enumerate(dict.fromkeys(steps), 1)]
    out += ["", "What bcic checked:"]
    for f in findings:
        out.append(f"  [{WORD[f['severity']]}] {f['title']}")
        out.append(_wrap(f["plain"], "      "))
    return "\n".join(out) + "\n"
