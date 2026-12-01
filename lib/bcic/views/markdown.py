"""Markdown view: a summary to paste into a forum post or bug report ("Get help").

Renders the report; computes nothing. Redacts beyond --redact: the bundle path, the boot ID and every
UUID except the published UEFI GUIDs (variable namespaces, signature types, Microsoft's owner GUID),
which name standards, not machines. Digests and certificate fingerprints stay: they identify software
and keys, not people, and helpers need them.
"""

from __future__ import annotations

import re

PUBLIC_GUIDS = {
    "8be4df61-93ca-11d2-aa0d-00e098032b8c", "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
    "605dab50-e046-4300-abb6-3dd810dd8b23", "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f",
    "a5c059a1-94e4-4aa7-87b5-ab155c2bf072", "c1c41626-504c-4092-aca9-41f936934328",
    "4aafd29d-68df-49ee-8aa9-347d375665a7", "77fa9abd-0359-4d32-bd60-28f4e78f784b",
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",   # EFI system partition type
}
UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
WORD = {"red": "Problem", "amber": "Needs attention", "green": "OK", "info": "Info"}
ORDER = {"red": 0, "amber": 1, "green": 2, "info": 3}


def redact(text: str) -> str:
    return UUID.sub(lambda m: m.group(0) if m.group(0).lower() in PUBLIC_GUIDS else "[id removed]", text)


def _cell(text) -> str:
    return redact(str(text)).replace("|", "\\|").replace("\n", " ")


def render(report: dict) -> str:
    v, m = report["verdict"], report.get("machine") or {}
    out = [f"## bcic {report['tool']['version']}: {WORD[v['severity']]}, {v['title']}", "",
           v["plain"], ""]
    machine = [(k, m.get(k)) for k in ("vendor", "product", "firmware_vendor", "firmware_version",
                                       "firmware_date", "os", "kernel")]
    if m.get("tpm"):
        machine.append(("tpm", ", ".join(filter(None, [m["tpm"].get("manufacturer"), ", ".join(m["tpm"].get("banks", []))]))))
    out += ["| Machine | |", "| --- | --- |"] + [f"| {k} | {_cell(val)} |" for k, val in machine if val] + [""]

    found = sorted(report["findings"], key=lambda f: ORDER[f["severity"]])
    attention = [f for f in found if f["severity"] in ("red", "amber")]
    out.append("### Needs attention" if attention else "### Nothing needs attention")
    for f in attention:
        out += ["", f"**{WORD[f['severity']]}: {f['title']}** (`{f['id']}`)", "", _cell(f["expert"])]
        for e in f["evidence"][:6]:
            out.append(f"- {_cell(e['label'])}: `{_cell(e['value'])[:160]}`")
    out += ["", "### All checks", "", "| Result | Check | Id |", "| --- | --- | --- |"]
    out += [f"| {WORD[f['severity']]} | {_cell(f['title'])} | `{f['id']}` |" for f in found]

    if report.get("readiness"):
        out += ["", "### 2026 certificate readiness", "", "| Store | Certificate | Present |", "| --- | --- | --- |"]
        out += [f"| {r['store']} | {_cell(r['label'])} | {'yes' if r['present'] else 'no'} |" for r in report["readiness"]]
    if report.get("witnesses"):
        out += ["", "### Witnesses", "", "| Id | Fact | Sources |", "| --- | --- | --- |"]
        out += [f"| {w['id']} | {_cell(w['fact'])} | "
                f"{'agree' if w.get('agree') else 'disagree' if w.get('agree') is False else 'not enough'} |"
                for w in report["witnesses"]]
    rows = [p for p in report.get("pcrs") or [] if p["index"] <= 7]
    if rows:
        bad = [p for p in rows if p["status"] != "match"]
        out += ["", "### PCR replay, 0 to 7", "",
                "Every PCR replays exactly." if not bad else
                "Differ: " + ", ".join(f"PCR {p['index']} {p['bank']} ({p['status']})" for p in bad)]
    if report.get("preflight"):
        out += ["", "### Before an update", ""]
        out += [f"- {WORD[i['severity']]}: {_cell(i['title'])}" for i in report["preflight"]]
    out += ["", f"_Made by bcic {report['tool']['version']} (read-only) on {report.get('generated_utc', '')}. "
            "Identifiers such as the boot ID and partition UUIDs are removed._", ""]
    return "\n".join(out)
