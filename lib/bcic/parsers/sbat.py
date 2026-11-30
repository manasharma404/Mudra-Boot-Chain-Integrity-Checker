"""SBAT: shim's revocation by generation number.

SbatLevelRT and a PE's .sbat section are CSV text, one component per line: `name,generation,...`.
The first line of SbatLevelRT is `sbat,1,<date-version>` (the level's date, e.g. 2024010900).
A boot component whose generation is below the level's entry for it is refused by shim.
Source: rhboot/shim, SBAT.md. Never raises on malformed input.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Sbat:
    version: str | None = None                       # the date-version from the "sbat,1,..." line
    entries: dict[str, int] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def parse(data: bytes) -> Sbat:
    out = Sbat()
    text = data.split(b"\0", 1)[0].decode("utf-8", "replace")
    for n, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        fields = [f.strip() for f in line.split(",")]
        if len(fields) < 2 or not fields[0]:
            out.problems.append(f"line {n + 1}: not 'name,generation'")
            continue
        try:
            gen = int(fields[1])
        except ValueError:
            out.problems.append(f"line {n + 1}: generation {fields[1]!r} is not a number")
            continue
        if fields[0] == "sbat" and out.version is None and len(fields) >= 3:
            out.version = fields[2]
        out.entries.setdefault(fields[0], gen)
    return out
