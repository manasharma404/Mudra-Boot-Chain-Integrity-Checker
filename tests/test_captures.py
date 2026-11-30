"""Every real capture in captures/ (kept out of git, so these skip in CI).

A capture from a real machine must load cleanly, and its firmware log must replay to the TPM's
PCRs 0-7 exactly: the firmware is the strongest witness we have.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bcic import bundle
from bcic.parsers import efivar, esl
from bcic.parsers.eventlog import parse
from bcic.replay import compare, replay

CAPTURES = Path(__file__).resolve().parent.parent / "captures"
FOUND = sorted(p for p in CAPTURES.iterdir()
               if p.name.endswith(".tar.gz") or (p.is_dir() and (p / "manifest.json").exists()))

pytestmark = pytest.mark.skipif(not FOUND, reason="no captures in captures/")


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.name)
def test_capture_loads_and_verifies(path: Path) -> None:
    b = bundle.load(path)
    assert not b.fatal
    assert [i for i in b.issues if i.id in ("COL.BUNDLE", "COL.CHECKSUM")] == []


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.name)
def test_capture_replays_to_its_tpm(path: Path) -> None:
    b = bundle.load(path)
    data = b.read("eventlog/binary_bios_measurements")
    if data is None:
        pytest.skip("capture has no event log")
    log = parse(data)
    assert log.problems == []
    rows = compare(replay(log), b.pcrs())
    assert rows
    assert [r for r in rows if r.pcr < 8 and r.status != "match"] == []


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.name)
def test_capture_report_validates(path: Path) -> None:
    import json

    import jsonschema

    from bcic.report import analyse
    report, code = analyse(path)
    schema = json.loads((CAPTURES.parent / "schema" / "report.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)
    assert code in (0, 1, 2)
    ids = {f["id"]: f["severity"] for f in report["findings"]}
    assert ids.get("MB.REPLAY") == "green"


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.name)
def test_firmware_agrees_with_our_authenticode_hash(path: Path) -> None:
    """The firmware is the oracle: for every boot program on the ESP that PCR 4 recorded,
    our Authenticode hash must equal the firmware's digest (W4)."""
    from bcic.parsers import pe
    from bcic.parsers.eventlog import EV_EFI_BOOT_SERVICES_APPLICATION
    b = bundle.load(path)
    data = b.read("eventlog/binary_bios_measurements")
    if data is None or not b.list("esp/files/"):
        pytest.skip("capture has no event log or no ESP files")
    log = parse(data)
    measured = {d for e in log.events if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION
                for d in e.digests.values()}
    for e in log.events:
        if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION and e.decoded.get("file_path"):
            rel = "esp/files/" + e.decoded["file_path"].replace("\\", "/").lstrip("/")
            match = {r.lower(): r for r in b.list("esp/files/")}.get(rel.lower())
            if match:
                blob = b.read(match)
                assert pe.parse(blob).authenticode(blob) in measured, match


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.name)
def test_capture_signature_databases_parse(path: Path) -> None:
    b = bundle.load(path)
    for name in ("PK", "KEK", "db", "dbx"):
        var = b.efivars().get(name)
        if var is not None:
            assert esl.parse(var.data).problems == [], name
            assert isinstance(var, efivar.EfiVar)
