"""Smoke tests for the shared test data: every fixture loads and every golden decode parses.

These guard against a fixture being lost, truncated or mangled (for example by a line-ending
conversion) before any parser test relies on it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
EVENTLOGS = FIXTURES / "eventlog"
GOLDEN = EVENTLOGS / "golden"

ALL_FIXTURES = sorted(p for p in FIXTURES.rglob("*") if p.is_file())
EVENTLOG_BINS = sorted(EVENTLOGS.glob("*.bin"))
GOLDEN_YAMLS = sorted(GOLDEN.glob("*.yaml"))


def rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def test_fixtures_present() -> None:
    assert len(EVENTLOG_BINS) == 7
    assert len(GOLDEN_YAMLS) == 7
    assert len(list((FIXTURES / "esl").iterdir())) == 5


@pytest.mark.parametrize("path", ALL_FIXTURES, ids=rel)
def test_every_fixture_loads(path: Path) -> None:
    data = path.read_bytes()
    assert data, f"{rel(path)} is empty"
    if path.suffix in (".yaml", ".md") or path.name.startswith("LICENSE"):
        text = data.decode("utf-8")
        assert "\r\n" not in text, f"{rel(path)} has Windows line endings"


@pytest.mark.parametrize("path", EVENTLOG_BINS, ids=rel)
def test_every_eventlog_has_a_golden_decode(path: Path) -> None:
    assert (GOLDEN / f"{path.name}.yaml").is_file()


@pytest.mark.parametrize("path", EVENTLOG_BINS, ids=rel)
def test_eventlog_starts_with_a_sha1_format_event(path: Path) -> None:
    # The first event is always the SHA-1 format: PCRIndex u32, EventType u32, Digest[20], EventSize u32.
    data = path.read_bytes()
    assert len(data) >= 32
    pcr = int.from_bytes(data[0:4], "little")
    assert pcr == 0


@pytest.mark.parametrize("path", GOLDEN_YAMLS, ids=rel)
def test_every_golden_yaml_parses(path: Path) -> None:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert "events" in doc
    # The replay table at the end: at least one bank, each with PCR 0.
    pcrs = doc.get("pcrs")
    assert isinstance(pcrs, dict) and pcrs, "missing pcrs: table"
    for bank, values in pcrs.items():
        assert 0 in values, f"bank {bank} has no PCR 0"


# Sizes from docs/TESTING.md.
ESL_SIZES = {
    "db-efivar.bin": 3096,
    "mixed.bin": 3172,
    "a.esl": 1600,
    "b.esl": 1492,
    "h.esl": 76,
}


@pytest.mark.parametrize("name,size", sorted(ESL_SIZES.items()))
def test_esl_fixture_sizes(name: str, size: int) -> None:
    assert (FIXTURES / "esl" / name).stat().st_size == size


def test_efivar_fixture_attribute_word() -> None:
    # efivarfs files start with a 4-byte little-endian attribute word; this one is 0x27.
    data = (FIXTURES / "esl" / "db-efivar.bin").read_bytes()
    assert int.from_bytes(data[:4], "little") == 0x27


def test_sample_reports_match_the_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schema" / "report.schema.json").read_text(encoding="utf-8"))
    for name in ("sample-report.json", "sample-report-red.json"):
        report = json.loads((ROOT / "schema" / name).read_text(encoding="utf-8"))
        jsonschema.validate(report, schema)
