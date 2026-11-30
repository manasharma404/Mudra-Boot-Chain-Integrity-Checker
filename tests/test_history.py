"""B5: the hash-chained boot history and the drift explainer (H2)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from bcic import cli, history
from bcic.parsers.eventlog import parse
from bcic.report import analyse
from bundles import GLOBAL, complete, fixture_files, write_dir
from test_analyse import SCHEMA, by_id
from test_eventlog import agile_event, spec_id
from test_witness import var_event

DBGUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"


def bundle_dir(tmp: Path, name: str, boot_id: str, log: bytes | None = None) -> Path:
    files = fixture_files()
    if log is not None:
        files["eventlog/binary_bios_measurements"] = log
    return write_dir(tmp / name, complete(files, boot_id=boot_id))


@pytest.fixture
def chain(tmp_path: Path) -> Path:
    store = tmp_path / "history"
    for i in (1, 2, 3):
        history.add(store, bundle_dir(tmp_path, f"b{i}", f"boot-{i}"))
    return store


# --- the chain ------------------------------------------------------------------------------------

def test_three_records_verify(chain: Path) -> None:
    recs = history.records(chain)
    assert [r["seq"] for r in recs] == [1, 2, 3]
    assert recs[0]["prev"] == "0" * 64 and recs[1]["prev"] == recs[0]["hash"]
    assert history.verify(chain) == []


def test_same_boot_is_not_recorded_twice(chain: Path, tmp_path: Path) -> None:
    assert history.add(chain, bundle_dir(tmp_path, "again", "boot-3"))["seq"] == 3
    assert len(history.records(chain)) == 3


def record_file(store: Path, seq: int) -> Path:
    return store / f"{seq:06d}.json"


def test_editing_a_record_is_caught_and_named(chain: Path) -> None:
    p = record_file(chain, 2)
    rec = json.loads(p.read_text())
    rec["severity"] = "green" if rec["severity"] != "green" else "red"
    p.write_text(json.dumps(rec))
    problems = history.verify(chain)
    assert problems and "record 2" in problems[0]


def test_deleting_a_record_is_caught(chain: Path) -> None:
    record_file(chain, 2).unlink()
    (chain / "000002.eventlog").unlink()
    problems = history.verify(chain)
    assert any("record 3" in p for p in problems)


def test_reordering_records_is_caught(chain: Path) -> None:
    a, b = record_file(chain, 2), record_file(chain, 3)
    ta, tb = a.read_text(), b.read_text()
    a.write_text(tb)
    b.write_text(ta)
    assert history.verify(chain)


def test_editing_a_stored_event_log_is_caught(chain: Path) -> None:
    log = chain / "000001.eventlog"
    log.write_bytes(log.read_bytes()[:-1] + b"\x00")
    problems = history.verify(chain)
    assert problems and "record 1" in problems[0] and "event log" in problems[0]


def test_hash_is_over_canonical_json(chain: Path) -> None:
    rec = history.records(chain)[0]
    body = {k: v for k, v in rec.items() if k != "hash"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert rec["hash"] == hashlib.sha256(canon).hexdigest()


# --- drift ------------------------------------------------------------------------------------------

def boot_log(*, version=b"1.0", boot_order=b"\x01\x00", loader=b"A" * 32, db=b"DB1", cmd=b"linux /vmlinuz quiet",
             gpt=b"G1", odd=b"X1") -> bytes:
    def ev(pcr, etype, data, digest=None):
        return agile_event(pcr, etype, [(0x000B, digest or hashlib.sha256(data).digest())], data)
    return (spec_id([(0x000B, 32)])
            + ev(0, 0x8, version)                                            # EV_S_CRTM_VERSION
            + var_event(1, 0x80000002, GLOBAL, "BootOrder", boot_order)
            + ev(3, 0x80000008, odd)                                         # unusual for PCR 3: no rule
            + ev(4, 0x80000003, b"\0" * 40, hashlib.sha256(loader).digest())
            + ev(5, 0x80000006, gpt)                                         # EV_EFI_GPT_EVENT
            + var_event(7, 0x80000001, DBGUID, "db", db)
            + ev(8, 0xD, cmd))


def test_drift_explains_each_change() -> None:
    a, b = parse(boot_log()), parse(boot_log(version=b"1.1", boot_order=b"\x02\x00", loader=b"B" * 32,
                                             db=b"DB2", cmd=b"linux /vmlinuz", gpt=b"G2", odd=b"X2"))
    drift = history.diff(a, b)
    by_pcr = {d["pcr"]: d for d in drift}
    assert set(by_pcr) == {0, 1, 3, 4, 5, 7, 8}
    assert by_pcr[0]["rule"] == "FIRMWARE"
    assert by_pcr[1]["rule"] == "BOOTMENU" and "BootOrder" in by_pcr[1]["change"]
    assert by_pcr[4]["rule"] == "BOOTLOADER"
    assert by_pcr[5]["rule"] == "PARTITIONS"
    assert by_pcr[7]["rule"] == "SBDB" and "db" in by_pcr[7]["change"]
    assert by_pcr[8]["rule"] == "GRUBCMD"
    assert by_pcr[3]["explained"] is False                # unknown changes are listed, never hidden
    assert all(d["explained"] for p, d in by_pcr.items() if p != 3)


def test_no_drift_between_identical_boots() -> None:
    assert history.diff(parse(boot_log()), parse(boot_log())) == []


def test_added_and_removed_events() -> None:
    extra = boot_log() + agile_event(8, 0xD, [(0x000B, hashlib.sha256(b"set timeout=5").digest())], b"set timeout=5")
    drift = history.diff(parse(boot_log()), parse(extra))
    assert [(d["pcr"], d["kind"]) for d in drift] == [(8, "added")]
    drift = history.diff(parse(extra), parse(boot_log()))
    assert [(d["pcr"], d["kind"]) for d in drift] == [(8, "removed")]


# --- command line and report -------------------------------------------------------------------------

def test_cli(chain: Path, tmp_path: Path, capsys) -> None:
    assert cli.history_cmd(["list", "--dir", str(chain)]) == 0
    assert "boot-3" in capsys.readouterr().out
    assert cli.history_cmd(["verify", "--dir", str(chain)]) == 0
    assert cli.history_cmd(["diff", "1", "3", "--dir", str(chain)]) == 0
    record_file(chain, 1).write_text("{}")
    assert cli.history_cmd(["verify", "--dir", str(chain)]) == 2
    assert cli.history_cmd(["nonsense"]) == 64


def test_report_with_history(tmp_path: Path) -> None:
    store = tmp_path / "h"
    history.add(store, bundle_dir(tmp_path, "old", "boot-1", boot_log()))
    new = bundle_dir(tmp_path, "new", "boot-2", boot_log(loader=b"Z" * 32))
    report, _ = analyse(new, history_dir=store)
    jsonschema.validate(report, SCHEMA)
    assert report["history"]["chain_ok"] is True
    assert [d["pcr"] for d in report["history"]["drift"]] == [4]
    ids = by_id(report)
    assert ids["H2.CHAIN"]["severity"] == "green" and ids["H2.DRIFT"]["severity"] == "info"
    assert "wording pending" not in ids["H2.DRIFT"]["title"]
    record_file(store, 1).write_text("{}")
    assert by_id(analyse(new, history_dir=store)[0])["H2.CHAIN"]["severity"] == "red"
