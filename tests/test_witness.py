"""B2c: witnesses. Every fact from two or more independent sources; disagreement is the finding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from bundles import GLOBAL, efivar_file, fixture_files
from test_analyse import by_id
from test_eventlog import agile_event, spec_id
from test_rollover import run

ROOT = Path(__file__).resolve().parent.parent
SHIM = "605dab50-e046-4300-abb6-3dd810dd8b23"
DBGUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SECUREBOOT = f"efivars/SecureBoot-{GLOBAL}"


def witness(report: dict, wid: str) -> dict:
    return {w["id"]: w for w in report["witnesses"]}[wid]


def var_event(pcr: int, etype: int, guid: str, name: str, data: bytes) -> bytes:
    import uuid
    body = (uuid.UUID(guid).bytes_le + len(name).to_bytes(8, "little") + len(data).to_bytes(8, "little")
            + name.encode("utf-16-le") + data)
    return agile_event(pcr, etype, [(0x000B, hashlib.sha256(body).digest())], body)


def log_with(*events: bytes) -> bytes:
    return spec_id([(0x000B, 32)]) + b"".join(events)


# --- W1 Secure Boot ------------------------------------------------------------------------------

def sb_files(var: bytes | None, measured: bytes, kernel: str | None) -> dict[str, bytes]:
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = log_with(
        var_event(7, 0x80000001, GLOBAL, "SecureBoot", measured))
    if var is None:
        files.pop(SECUREBOOT, None)
    else:
        files[SECUREBOOT] = efivar_file(var, 6)
    if kernel is not None:
        files["system/kernel-sb.txt"] = f"efi: EFI v2.7\nBluetooth: hci0: Secure boot is disabled\n{kernel}\n".encode()
    return files


def test_w1_three_sources_agree(tmp_path: Path) -> None:
    report, _ = run(tmp_path, sb_files(b"\x01", b"\x01", "Secure boot enabled"))
    w = witness(report, "W1")
    assert w["agree"] is True and len(w["sources"]) == 3
    assert by_id(report)["W1.SECUREBOOT"]["severity"] == "green"


def test_w1_kernel_line_is_matched_exactly_not_bluetooth(tmp_path: Path) -> None:
    report, _ = run(tmp_path, sb_files(b"\x01", b"\x01", "secureboot: Secure boot enabled"))
    assert witness(report, "W1")["agree"] is True


def test_w1_measured_disagrees_with_variable_is_red(tmp_path: Path) -> None:
    report, _ = run(tmp_path, sb_files(b"\x01", b"\x00", "Secure boot enabled"))
    assert witness(report, "W1")["agree"] is False
    assert by_id(report)["W1.SECUREBOOT"]["severity"] == "red"


def test_w1_two_sources(tmp_path: Path) -> None:
    report, _ = run(tmp_path, sb_files(b"\x01", b"\x01", None))
    w = witness(report, "W1")
    assert w["agree"] is True and len(w["sources"]) == 2
    f = by_id(report)["W1.SECUREBOOT"]
    assert f["severity"] == "green" and "wording pending" not in f["title"]


# --- W2 policy unchanged since boot ----------------------------------------------------------------

def policy_files(db_now: bytes, db_then: bytes) -> dict[str, bytes]:
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = log_with(
        var_event(7, 0x80000001, GLOBAL, "SecureBoot", b"\x01"),
        var_event(7, 0x80000001, DBGUID, "db", db_then))
    files[f"efivars/db-{DBGUID}"] = efivar_file(db_now)
    files[SECUREBOOT] = efivar_file(b"\x01", 6)
    return files


def test_w2_unchanged(tmp_path: Path) -> None:
    db = (ROOT / "fixtures" / "esl" / "a.esl").read_bytes()
    report, _ = run(tmp_path, policy_files(db, db))
    assert witness(report, "W2")["agree"] is True
    assert by_id(report)["W2.POLICY"]["severity"] == "green"


def test_w2_changed_since_boot_is_amber(tmp_path: Path) -> None:
    a = (ROOT / "fixtures" / "esl" / "a.esl").read_bytes()
    b = (ROOT / "fixtures" / "esl" / "mixed.bin").read_bytes()[4:]
    report, _ = run(tmp_path, policy_files(b, a))
    f = by_id(report)["W2.POLICY"]
    assert f["severity"] == "amber" and "db" in f["expert"]


def test_w2_absent_variable_measured_as_empty(tmp_path: Path) -> None:
    files = policy_files(b"", b"")
    del files[f"efivars/db-{DBGUID}"]
    assert witness(run(tmp_path, files)[0], "W2")["agree"] is True


def test_w2_digest_over_data_only_is_a_quirk(tmp_path: Path) -> None:
    import uuid
    data = (ROOT / "fixtures" / "esl" / "a.esl").read_bytes()
    body = (uuid.UUID(DBGUID).bytes_le + (2).to_bytes(8, "little") + len(data).to_bytes(8, "little")
            + "db".encode("utf-16-le") + data)
    quirky = agile_event(7, 0x80000001, [(0x000B, hashlib.sha256(data).digest())], body)
    files = policy_files(data, data)
    files["eventlog/binary_bios_measurements"] = log_with(quirky)
    ids = by_id(run(tmp_path, files)[0])
    assert ids["MB.QUIRK"]["severity"] == "info" and "db" in ids["MB.QUIRK"]["expert"]
    assert ids["W2.POLICY"]["severity"] == "green"


# --- W5 MOK and W6 SBAT ------------------------------------------------------------------------------

def test_w5_moklist(tmp_path: Path) -> None:
    mok = b"some MOK list bytes"
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = log_with(
        agile_event(14, 0xD, [(0x000B, hashlib.sha256(mok).digest())], b"MokList\0"))
    files[f"efivars/MokListRT-{SHIM}"] = efivar_file(mok, 6)
    report, _ = run(tmp_path / "a", files)
    assert witness(report, "W5")["agree"] is True
    files[f"efivars/MokListRT-{SHIM}"] = efivar_file(b"changed", 6)
    report, _ = run(tmp_path / "b", files)
    assert witness(report, "W5")["agree"] is False
    assert by_id(report)["W5.MOK"]["severity"] == "amber"


def test_w6_sbat(tmp_path: Path) -> None:
    level = b"sbat,1,2021030218\n"
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = log_with(
        var_event(7, 0x800000E0, SHIM, "SbatLevel", level))
    files[f"efivars/SbatLevelRT-{SHIM}"] = efivar_file(level, 6)
    assert witness(run(tmp_path / "a", files)[0], "W6")["agree"] is True
    files[f"efivars/SbatLevelRT-{SHIM}"] = efivar_file(b"sbat,1,2024010900\n", 6)
    report, _ = run(tmp_path / "b", files)
    assert by_id(report)["W6.SBAT"]["severity"] == "amber"


# --- W3 and W8 -------------------------------------------------------------------------------------------

def test_w3_mirrors_replay(tmp_path: Path) -> None:
    w = witness(run(tmp_path, fixture_files())[0], "W3")
    assert w["agree"] is True and w["finding"] == "MB.REPLAY"


def fwupd(sb: str, pk: str, db: str) -> bytes:
    attrs = [{"AppstreamId": "org.fwupd.hsi.Uefi.SecureBoot", "HsiResult": sb},
             {"AppstreamId": "org.fwupd.hsi.Uefi.Pk", "HsiResult": pk},
             {"AppstreamId": "org.fwupd.hsi.Uefi.Db", "HsiResult": db}]
    return json.dumps({"SecurityAttributes": attrs}).encode()


def test_w8_agrees_with_fwupd(tmp_path: Path) -> None:
    files = fixture_files()
    files["fwupd/security.json"] = fwupd("enabled", "valid", "valid")   # fixture db has UEFI CA 2023
    report, _ = run(tmp_path, files)
    assert witness(report, "W8")["agree"] is True
    assert "W8.FWUPD" not in by_id(report)


def test_w8_disagreement_is_reported_with_both_values(tmp_path: Path) -> None:
    files = fixture_files()
    files["fwupd/security.json"] = fwupd("not-enabled", "valid", "valid")
    report, _ = run(tmp_path, files)
    f = by_id(report)["W8.FWUPD"]
    assert f["severity"] == "info" and "Uefi.SecureBoot" in f["expert"]


def test_witnesses_tolerate_garbage_fwupd(tmp_path: Path) -> None:
    files = fixture_files()
    files["fwupd/security.json"] = b"{not json"
    report, _ = run(tmp_path, files)
    assert "W8" not in {w["id"] for w in report["witnesses"]}
