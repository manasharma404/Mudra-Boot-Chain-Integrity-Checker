"""Read tpm2_eventlog's golden decodes line by line.

Not a YAML load on purpose: event-uefi-sha1-log.bin.yaml repeats keys inside one mapping, so a
YAML loader would keep only the last event (docs/TESTING.md). This reader relies only on the
layout every golden file shares: event-level keys at indent 2, digest entries as
"  - AlgorithmId: X" followed by "    Digest: HEX", and the "pcrs:" table at the end.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

EVENT_KEY = re.compile(r"^(?:- |  )([A-Za-z]+):\s*(.*)$")
ALG_LINE = re.compile(r"^  - AlgorithmId:\s*(\w+)\s*$")
DIGEST_LINE = re.compile(r'^    Digest:\s*"?([0-9a-fA-F]+)"?\s*$')
NESTED_KEY = re.compile(r"^    ([A-Za-z]+):\s*(.*)$")
BANK_LINE = re.compile(r"^  ([a-z0-9_]+):\s*$")
PCR_LINE = re.compile(r"^    (\d+)\s*:\s*0x([0-9a-fA-F]+)\s*$")


@dataclass
class GoldenEvent:
    pcr: int = -1
    type: str = ""
    digests: dict[str, str] = field(default_factory=dict)
    fields: dict[str, str] = field(default_factory=dict)  # Event's direct children, as text


@dataclass
class Golden:
    events: list[GoldenEvent]
    pcrs: dict[str, dict[int, str]]


def load(path: Path) -> Golden:
    lines = path.read_text(encoding="utf-8").splitlines()
    events: list[GoldenEvent] = []
    cur: GoldenEvent | None = None
    pending_alg: str | None = None
    in_event_body = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("pcrs:"):
            break
        i += 1
        m = EVENT_KEY.match(line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            starts_event = key == "EventNum" or (key == "PCRIndex" and (cur is None or cur.pcr >= 0))
            if starts_event:
                cur = GoldenEvent()
                events.append(cur)
            assert cur is not None, f"{path.name}: key {key} before any event"
            in_event_body = key == "Event"
            pending_alg = None
            if key == "PCRIndex":
                cur.pcr = int(val)
            elif key == "EventType":
                cur.type = val
            elif key == "Digest":  # the SHA-1 format header event: one SHA-1 digest
                cur.digests["sha1"] = val.strip('"').lower()
            continue
        m = ALG_LINE.match(line)
        if m and cur is not None:
            pending_alg = m.group(1)
            continue
        m = DIGEST_LINE.match(line)
        if m and cur is not None and pending_alg is not None:
            cur.digests[pending_alg] = m.group(1).lower()
            pending_alg = None
            continue
        m = NESTED_KEY.match(line)
        if m and cur is not None and in_event_body:
            cur.fields[m.group(1)] = m.group(2).strip()

    pcrs: dict[str, dict[int, str]] = {}
    bank: str | None = None
    for line in lines[i + 1:]:
        m = BANK_LINE.match(line)
        if m:
            bank = m.group(1)
            pcrs[bank] = {}
            continue
        m = PCR_LINE.match(line)
        if m and bank is not None:
            pcrs[bank][int(m.group(1))] = m.group(2).lower()
    return Golden(events=events, pcrs=pcrs)


def unquote(value: str) -> str:
    """'abc' or "abc" -> abc (YAML scalar quoting as tpm2_eventlog writes it)."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value
