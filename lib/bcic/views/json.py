"""JSON view: the report object itself (schema/report.schema.json)."""

from __future__ import annotations

import json as _json


def render(report: dict) -> str:
    return _json.dumps(report, indent=2, ensure_ascii=False) + "\n"
