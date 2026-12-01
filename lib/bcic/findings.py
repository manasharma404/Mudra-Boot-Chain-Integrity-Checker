"""Findings: one record per checked fact, rendered by every view (schema/report.schema.json).

Checks decide severity and write the expert facts; the user-facing title, plain text and fix
steps come from texts/en.yaml, keyed by finding id, so the owner can edit them without code.
A different outcome of the same check uses a variant key, `ID@variant` (for example
`SB.STATE@off`). A missing variant never borrows the base wording, which describes another
outcome: it shows as "wording pending" and the views fall back to the expert facts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

DEFAULT_TEXTS = Path(__file__).resolve().parents[2] / "texts" / "en.yaml"
SEVERITY_ORDER = {"info": 0, "green": 1, "amber": 2, "red": 3}


class _Keep(dict):
    """Leave unknown {placeholders} visible instead of raising."""
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _fill(text: str, params: dict) -> str:
    try:
        return text.format_map(_Keep({k: _show(v) for k, v in params.items()}))
    except (ValueError, IndexError):
        return text


def _show(value) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or "none"
    return str(value)


@dataclass
class Wording:
    title: str
    plain: str
    fix: list[str]
    status: str        # final | draft | pending


class Texts:
    def __init__(self, entries: dict):
        self.entries = entries or {}

    def get(self, fid: str, variant: str | None = None, params: dict | None = None) -> Wording:
        key = f"{fid}@{variant}" if variant else fid
        e = self.entries.get(key)
        if not isinstance(e, dict):
            return Wording(f"{key} (wording pending)", "", [], "pending")
        params = params or {}
        return Wording(
            title=_fill(str(e.get("title", key)), params),
            plain=_fill(str(e.get("plain", "")), params),
            fix=[_fill(str(s), params) for s in (e.get("fix") or [])],
            status="draft" if e.get("draft") else "final",
        )


def load_texts(path: Path = DEFAULT_TEXTS) -> Texts:
    return Texts(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})


@dataclass
class Evidence:
    label: str
    value: str
    source: str = ""


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    plain: str
    expert: str
    fix: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    witnesses: list[str] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    wording: str = "final"      # not in the JSON: lets views mark draft or pending wording
    variant: str = ""           # not in the JSON: which wording variant was used (modes.outcome reads it)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("wording")
        d.pop("variant")
        d["evidence"] = [{k: v for k, v in e.items() if v != "" or k != "source"} for e in d["evidence"]]
        return d


def make(fid: str, severity: str, category: str, texts: Texts, expert: str, *,
         variant: str | None = None, params: dict | None = None,
         evidence: list[Evidence] | None = None, witnesses: list[str] | None = None,
         refs: list[str] | None = None) -> Finding:
    w = texts.get(fid, variant, params)
    return Finding(fid, severity, category, w.title, w.plain or expert, expert,
                   [] if severity in ("green", "info") else w.fix,
                   evidence or [], witnesses or [], refs or [], w.status, variant or "")


def worst(findings: list[Finding]) -> str:
    sev = [f.severity for f in findings if f.severity != "info"]
    return max(sev, key=SEVERITY_ORDER.__getitem__) if sev else "green"


def verdict(findings: list[Finding], texts: Texts, variant: str | None = None) -> dict:
    severity = worst(findings)
    counts = {s: sum(f.severity == s for f in findings) for s in ("green", "amber", "red", "info")}
    w = texts.get("VERDICT", variant or severity)
    attention = [f"{f.id} {f.severity}" for f in sorted(findings, key=lambda f: -SEVERITY_ORDER[f.severity])
                 if f.severity in ("amber", "red")]
    expert = "; ".join(attention) if attention else "every check is green"
    return {"severity": severity, "title": w.title, "plain": w.plain or expert,
            "expert": expert, "counts": counts}
