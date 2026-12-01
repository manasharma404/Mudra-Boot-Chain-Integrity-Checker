"""What each Mudra mode says about this start: one of a few typical outcomes, then a headline, a
line and a button label per mode, from texts/en.yaml with this boot's facts filled in.

Outcomes, first match wins:
  unreadable  the bundle could not be analysed
  problem     something is wrong now (a red finding)
  off         Secure Boot is off
  updated     something that starts the computer changed after it started (an update before a restart)
  not-ready   starts securely, but Microsoft's 2023 certificates are missing
  attention   anything else that needs attention (an amber finding)
  secure      everything checks out

Wording: MODE.<mode>@<outcome> if it exists, else MODE.<mode>@<state> for modes whose data can be
missing (history@empty, whatif@empty, whatif@prediction), else MODE.<mode>. Placeholders such as
{things} or {first} are filled from this report, so the same outcome reads differently on every start.
"""

from __future__ import annotations

from bcic.findings import Finding, Texts

OUTCOMES = ("unreadable", "problem", "off", "updated", "not-ready", "attention", "secure")
MODES = ("history", "plain", "expert", "whatif")
CHANGED = {"W2.POLICY", "W4.ESP", "W5.MOK", "W6.SBAT", "LUKS.AT.RISK"}
ORDER = {"red": 0, "amber": 1, "green": 2, "info": 3}


def outcome(found: list[Finding], fatal: bool = False) -> str:
    if fatal:
        return "unreadable"
    sev = {f.id: f.severity for f in found}
    if any(f.severity == "red" for f in found):
        return "problem"
    if any(f.id == "SB.STATE" and f.variant == "off" for f in found):
        return "off"
    if any(f.id in CHANGED and f.severity == "amber" for f in found):
        return "updated"
    if sev.get("RO.KEK2023") == "amber" or sev.get("RO.DB.UEFICA2023") == "amber":
        return "not-ready"
    if any(f.severity == "amber" for f in found):
        return "attention"
    return "secure"


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one}" if count == 1 else f"{count} {many or one + 's'}"


def facts(report: dict) -> dict:
    """The numbers and names a mode line may quote, from the finished report."""
    found = report.get("findings", [])
    attention = sorted((f for f in found if f["severity"] in ("red", "amber")), key=lambda f: ORDER[f["severity"]])
    wit = report.get("witnesses") or []
    rows = [p for p in report.get("pcrs") or [] if p.get("index", 99) <= 7]
    hist = report.get("history") or {}
    drift = hist.get("drift") or []
    pred = report.get("prediction") or {}
    return {
        "checks": len(found),
        "things": _n(len(attention), "thing"),
        "first": attention[0]["title"] if attention else "Nothing needs attention",
        "agree": f"{sum(1 for w in wit if w.get('agree') is True)} of {len(wit)}",
        "pcrs": f"{sum(1 for p in rows if p.get('status') == 'match')} of {len(rows)}",
        "events": len(report.get("events") or []),
        "starts": _n(len(hist.get("records") or []), "start"),
        "changes": _n(len(drift), "change") if drift else "nothing changed",
        "update": pred.get("update", ""),
    }


class _Keep(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _entry(texts: Texts, mode: str, key: str) -> dict | None:
    e = texts.entries.get(f"MODE.{mode}" + (f"@{key}" if key else ""))
    return e if isinstance(e, dict) else None


def _keys(mode: str, report: dict, out: str) -> list[str]:
    """Most specific first. Missing data wins (nothing outcome-specific to show); a prediction beats
    the outcome on What-if, because it is about this very update."""
    if mode == "history" and not (report.get("history") or {}).get("records"):
        return ["empty", ""]
    if mode == "whatif" and report.get("prediction"):
        return ["prediction", out, ""]
    return [out, ""]


def texts_for(report: dict, out: str, texts: Texts) -> dict:
    """mode -> {title, lead, cta}; the verdict mode keeps the verdict's own words."""
    params = facts(report)
    v = report["verdict"]
    modes = {"verdict": {"title": v["title"], "lead": v["plain"], "cta": "Show what to do"}}
    for mode in MODES:
        keys = [k for k in _keys(mode, report, out) if _entry(texts, mode, k)]
        if not keys:
            continue
        w = texts.get(f"MODE.{mode}", keys[0] or None, params)
        cta = next((str(_entry(texts, mode, k)["cta"]) for k in keys if _entry(texts, mode, k).get("cta")), "")
        modes[mode] = {"title": w.title, "lead": w.plain, "cta": cta.format_map(_Keep(params))}
    return modes
