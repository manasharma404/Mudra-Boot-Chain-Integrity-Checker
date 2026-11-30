"""Differential tests: our event-log decode against tpm2_eventlog's golden decodes.

Per docs/TESTING.md we compare PCR index, event type and every digest (not decoded text, which
differs between tpm2_eventlog versions), plus variable names and boot-program paths, which all
golden versions print the same way.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

import golden
from bcic.parsers.eventlog import EV_NO_ACTION, parse

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "eventlog"
LOGS = sorted(FIXTURES.glob("*.bin"))


def load(path: Path):
    return parse(path.read_bytes()), golden.load(FIXTURES / "golden" / f"{path.name}.yaml")


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_decode_matches_golden_event_by_event(path: Path) -> None:
    log, gold = load(path)
    assert log.problems == []
    assert len(log.events) == len(gold.events)
    for ours, theirs in zip(log.events, gold.events):
        where = f"event {ours.index} at byte {ours.offset}"
        assert ours.pcr == theirs.pcr, where
        assert ours.type_name == theirs.type, where
        assert {alg: d.hex() for alg, d in ours.digests.items()} == theirs.digests, where


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_variable_names_match_golden(path: Path) -> None:
    log, gold = load(path)
    checked = 0
    for ours, theirs in zip(log.events, gold.events):
        if "UnicodeName" not in theirs.fields:
            continue
        assert ours.decoded.get("variable_guid") == theirs.fields["VariableName"]
        assert ours.decoded.get("variable_name") == golden.unquote(theirs.fields["UnicodeName"])
        checked += 1
    assert checked > 0


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_boot_program_paths_match_golden(path: Path) -> None:
    log, gold = load(path)
    for ours, theirs in zip(log.events, gold.events):
        m = re.search(r"File\(([^)]*)\)", theirs.fields.get("DevicePath", ""))
        if m:
            assert ours.decoded.get("file_path") == m.group(1)


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_variable_data_lengths_match_golden(path: Path) -> None:
    log, gold = load(path)
    for ours, theirs in zip(log.events, gold.events):
        if "VariableDataLength" in theirs.fields:
            assert len(ours.decoded["variable_data"]) == int(theirs.fields["VariableDataLength"])


def test_real_firmware_quirk_is_a_note_not_a_problem() -> None:
    # event-postcode.bin: the "Shim" authority events carry 6 bytes after the declared
    # 1080-byte certificate. The log is fine; that event's data is odd.
    log = parse((FIXTURES / "event-postcode.bin").read_bytes())
    assert log.problems == []
    assert log.notes == [
        "event 40 at byte 23763: variable Shim: 6 extra bytes after data",
        "event 54 at byte 27150: variable Shim: 6 extra bytes after data",
    ]
    assert len(log.events[40].decoded["variable_data"]) == 1080


def test_formats_and_banks() -> None:
    expected = {
        "event-arch-linux.bin": ("crypto-agile", ["sha1", "sha256"]),
        "event-gce-ubuntu-2104-log.bin": ("crypto-agile", ["sha1", "sha256", "sha384"]),
        "event-moklisttrusted.bin": ("crypto-agile", ["sha256"]),
        "event-uefi-sha1-log.bin": ("sha1", ["sha1"]),
    }
    for name, (fmt, banks) in expected.items():
        log = parse((FIXTURES / name).read_bytes())
        assert log.format == fmt, name
        assert [a.name for a in log.algorithms] == banks, name


def test_decodes_separator_action_and_ipl_strings() -> None:
    log = parse((FIXTURES / "event-moklisttrusted.bin").read_bytes())
    seps = [e for e in log.events if e.type_name == "EV_SEPARATOR"]
    assert seps and all(e.decoded.get("separator") == 0 for e in seps)
    actions = [e.decoded.get("text") for e in log.events if e.type_name == "EV_EFI_ACTION"]
    assert "Calling EFI Application from Boot Option" in actions
    ipl = [e.decoded.get("text") for e in log.events if e.type_name == "EV_IPL"]
    assert "MokList\0" in ipl


# --- synthetic logs: things no fixture has -------------------------------------------------------

def sha1_event(pcr: int, etype: int, digest: bytes, data: bytes) -> bytes:
    return struct.pack("<II", pcr, etype) + digest + struct.pack("<I", len(data)) + data


def spec_id(algs: list[tuple[int, int]]) -> bytes:
    body = b"Spec ID Event03\0" + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, len(algs))
    body += b"".join(struct.pack("<HH", a, s) for a, s in algs) + b"\0"
    return sha1_event(0, EV_NO_ACTION, bytes(20), body)


def agile_event(pcr: int, etype: int, digests: list[tuple[int, bytes]], data: bytes) -> bytes:
    out = struct.pack("<III", pcr, etype, len(digests))
    out += b"".join(struct.pack("<H", a) + d for a, d in digests)
    return out + struct.pack("<I", len(data)) + data


def test_digest_sizes_come_from_the_spec_id_table() -> None:
    # An algorithm we have never heard of (0x7777, 7-byte digests) must still parse.
    blob = spec_id([(0x000B, 32), (0x7777, 7)])
    blob += agile_event(0, 0x80000008, [(0x000B, b"\x11" * 32), (0x7777, b"\x22" * 7)], b"xy")
    log = parse(blob)
    assert log.problems == []
    assert log.notes == []
    assert log.events[1].digests["sha256"] == b"\x11" * 32
    assert log.events[1].digests["alg_0x7777"] == b"\x22" * 7
    assert log.events[1].data == b"xy"


def test_startup_locality_is_decoded() -> None:
    blob = spec_id([(0x000B, 32)])
    blob += agile_event(0, EV_NO_ACTION, [(0x000B, bytes(32))], b"StartupLocality\0\x03")
    log = parse(blob)
    assert log.events[1].decoded == {"startup_locality": 3}


def test_trailing_bytes_are_a_problem_not_an_exception() -> None:
    data = (FIXTURES / "event-arch-linux.bin").read_bytes() + b"\x01\x02\x03"
    log = parse(data)
    assert len(log.events) == len(parse(data[:-3]).events)
    assert any("trailing" in p for p in log.problems)


def test_zero_padding_at_the_end_is_ignored() -> None:
    data = (FIXTURES / "event-arch-linux.bin").read_bytes()
    log = parse(data + bytes(4096))
    assert len(log.events) == len(parse(data).events)
    assert not any("trailing" in p for p in log.problems)


def test_empty_and_tiny_inputs() -> None:
    assert parse(b"").events == []
    assert parse(b"").problems
    assert parse(b"\x00" * 10).events == []


def test_unknown_algorithm_in_an_event_stops_with_a_problem() -> None:
    blob = spec_id([(0x000B, 32)])
    blob += agile_event(4, 0x80000003, [(0x0099, b"\x00" * 32)], b"")
    log = parse(blob)
    assert len(log.events) == 1
    assert any("0x0099" in p for p in log.problems)
