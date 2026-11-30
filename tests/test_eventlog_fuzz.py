"""Hostile input: truncated and corrupted copies of every fixture must never raise.

Seeded, so a failure reproduces. Property-based fuzzing with Hypothesis comes in B4.
"""

from __future__ import annotations

import random
import struct
from pathlib import Path

import pytest

from bcic.parsers.eventlog import parse
from bcic.replay import replay

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "eventlog"
LOGS = sorted(FIXTURES.glob("*.bin"))


def check(data: bytes) -> None:
    log = parse(data)
    replay(log)
    for e in log.events:
        assert 0 <= e.offset < max(len(data), 1)


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_truncated_copies_do_not_raise(path: Path) -> None:
    data = path.read_bytes()
    cuts = list(range(0, min(len(data), 400))) + list(range(400, len(data), 97))
    for n in cuts:
        check(data[:n])


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_corrupted_copies_do_not_raise(path: Path) -> None:
    rng = random.Random(f"bcic:{path.name}")
    data = path.read_bytes()
    for _ in range(300):
        buf = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        check(bytes(buf))


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_huge_length_fields_do_not_raise(path: Path) -> None:
    # Overwrite every aligned u32 near the start, one at a time, with extreme values.
    data = path.read_bytes()
    for off in range(0, min(len(data) - 4, 600), 4):
        for value in (0xFFFFFFFF, 0x7FFFFFFF, 0x10000):
            buf = bytearray(data)
            buf[off:off + 4] = struct.pack("<I", value)
            check(bytes(buf))
