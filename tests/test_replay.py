"""Replay: recompute PCRs from the event log and compare with golden tables and the TPM."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import golden
from bcic.parsers.eventlog import parse
from bcic.replay import compare, parse_measure_log, replay
from test_eventlog import agile_event, spec_id

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "eventlog"
LOGS = sorted(FIXTURES.glob("*.bin"))


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_replay_matches_golden_pcr_table(path: Path) -> None:
    log = parse(path.read_bytes())
    gold = golden.load(FIXTURES / "golden" / f"{path.name}.yaml")
    result = replay(log)
    assert result.problems == []
    ours = {bank: {pcr: v.hex() for pcr, v in values.items()} for bank, values in result.pcrs.items()}
    assert ours == gold.pcrs


def extend(pcr: bytes, digest: bytes) -> bytes:
    return hashlib.sha256(pcr + digest).digest()


def test_startup_locality_sets_pcr0_start_value() -> None:
    d = hashlib.sha256(b"crtm").digest()
    blob = spec_id([(0x000B, 32)])
    blob += agile_event(0, 3, [(0x000B, bytes(32))], b"StartupLocality\0\x03")
    blob += agile_event(0, 8, [(0x000B, d)], b"v")
    result = replay(parse(blob))
    assert result.locality == 3
    assert result.pcrs["sha256"][0] == extend(bytes(31) + b"\x03", d)


def actual_from(result) -> dict[str, dict[int, bytes]]:
    return {bank: dict(values) for bank, values in result.pcrs.items()}


def test_compare_all_match_on_a_fixture() -> None:
    result = replay(parse((FIXTURES / "event-moklisttrusted.bin").read_bytes()))
    actual = actual_from(result)
    for pcr in range(24):  # untouched PCRs read as zeros (16-23 are not checked anyway)
        actual["sha256"].setdefault(pcr, bytes(32))
    statuses = {r.pcr: r.status for r in compare(result, actual)}
    assert all(statuses[p] == "match" for p in range(8))
    assert all(statuses[p] == "not-checked" for p in range(16, 24))


def test_compare_flags_a_tampered_low_pcr_as_mismatch() -> None:
    result = replay(parse((FIXTURES / "event-moklisttrusted.bin").read_bytes()))
    actual = actual_from(result)
    actual["sha256"][7] = bytes(32)
    by_pcr = {r.pcr: r for r in compare(result, actual)}
    assert by_pcr[7].status == "mismatch"
    assert by_pcr[7].expected == result.pcrs["sha256"][7]


def test_compare_pcr_8_to_15_differing_without_measure_log_is_not_a_mismatch() -> None:
    result = replay(parse((FIXTURES / "event-moklisttrusted.bin").read_bytes()))
    actual = actual_from(result)
    actual["sha256"][11] = b"\x42" * 32  # systemd extends PCR 11 after the firmware hands over
    by_pcr = {r.pcr: r for r in compare(result, actual)}
    assert by_pcr[11].status == "extended-after-boot"


def test_compare_replays_the_systemd_measure_log_on_top() -> None:
    result = replay(parse((FIXTURES / "event-moklisttrusted.bin").read_bytes()))
    d = hashlib.sha256(b"enter-initrd").digest()
    record = {"pcr": 11, "digests": [{"hashAlg": "sha256", "digest": d.hex()}],
              "content_type": "systemd", "content": {"string": "enter-initrd"}}
    measure = parse_measure_log(b"\x1e" + json.dumps(record).encode() + b"\n")
    assert measure.problems == []
    actual = actual_from(result)
    actual["sha256"][11] = extend(bytes(32), d)
    by_pcr = {r.pcr: r for r in compare(result, actual, measure)}
    assert by_pcr[11].status == "match"
    actual["sha256"][11] = b"\x42" * 32
    by_pcr = {r.pcr: r for r in compare(result, actual, measure)}
    assert by_pcr[11].status == "mismatch"


def test_compare_bank_missing_from_log() -> None:
    result = replay(parse((FIXTURES / "event-moklisttrusted.bin").read_bytes()))
    rows = compare(result, {"sha1": {0: bytes(20)}})
    assert [r.status for r in rows] == ["bank-not-in-log"]


def test_measure_log_garbage_is_a_problem_not_an_exception() -> None:
    m = parse_measure_log(b"\x1enot json\n\x1e{\"pcr\": \"x\"}\n\x1e[1,2]\n")
    assert m.records == []
    assert len(m.problems) == 3
