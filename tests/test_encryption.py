"""B2b: LUKS.TPM, LUKS.AT.RISK, MB.QUIRK from event notes, MB.UNKNOWN."""

from __future__ import annotations

from pathlib import Path

from bcic.checks.encryption import parse_tokens
from bundles import fixture_files
from test_analyse import by_id
from test_eventlog import agile_event, spec_id
from test_rollover import run
from test_witness import policy_files

ROOT = Path(__file__).resolve().parent.parent

TPM_TOKEN = b"""Tokens:
  0: systemd-tpm2
\ttpm2-hash-pcrs:   7
\ttpm2-pcr-bank:    sha256
\ttpm2-pubkey-pcrs: n/a
\ttpm2-primary-alg: ecc
\ttpm2-pin:         false
\tKeyslot:    1
  1: systemd-recovery
\tKeyslot:    2
"""
PASSWORD_ONLY = b"Tokens:\n"


def test_parse_tokens() -> None:
    toks = parse_tokens(TPM_TOKEN.decode())
    assert [t["type"] for t in toks] == ["systemd-tpm2", "systemd-recovery"]
    assert toks[0]["pcrs"] == [7] and toks[0]["bank"] == "sha256" and toks[0]["pin"] is False
    assert parse_tokens("Tokens:\n  0: systemd-tpm2\n\ttpm2-hash-pcrs:   0+2+7\n")[0]["pcrs"] == [0, 2, 7]
    assert parse_tokens("garbage\n\x00\n") == []


def test_tpm_volume_is_listed(tmp_path: Path) -> None:
    files = fixture_files()
    files["luks/nvme0n1p2.tokens.txt"] = TPM_TOKEN
    files["luks/sda1.tokens.txt"] = PASSWORD_ONLY
    f = by_id(run(tmp_path, files)[0])["LUKS.TPM"]
    assert f["severity"] == "info"
    assert "nvme0n1p2" in f["expert"] and "PCR 7" in f["expert"] and "sda1" not in f["expert"]


def test_pcr7_volume_with_unchanged_policy_is_not_at_risk(tmp_path: Path) -> None:
    a = (ROOT / "fixtures" / "esl" / "a.esl").read_bytes()
    files = policy_files(a, a)
    files["luks/nvme0n1p2.tokens.txt"] = TPM_TOKEN
    ids = by_id(run(tmp_path, files)[0])
    assert "LUKS.TPM" in ids and "LUKS.AT.RISK" not in ids


def test_no_tpm_volume_no_finding(tmp_path: Path) -> None:
    files = fixture_files()
    files["luks/sda1.tokens.txt"] = PASSWORD_ONLY
    assert "LUKS.TPM" not in by_id(run(tmp_path, files)[0])


def test_pcr7_volume_with_changed_policy_is_at_risk(tmp_path: Path) -> None:
    a = (ROOT / "fixtures" / "esl" / "a.esl").read_bytes()
    b = (ROOT / "fixtures" / "esl" / "mixed.bin").read_bytes()[4:]
    files = policy_files(b, a)
    files["luks/nvme0n1p2.tokens.txt"] = TPM_TOKEN
    f = by_id(run(tmp_path, files)[0])["LUKS.AT.RISK"]
    assert f["severity"] == "amber" and "nvme0n1p2" in f["expert"]
    assert f["fix"]


def test_event_notes_become_mb_quirk(tmp_path: Path) -> None:
    f = by_id(run(tmp_path, fixture_files("event-postcode.bin"))[0])["MB.QUIRK"]
    assert "6 extra bytes" in f["expert"]


def test_unknown_event_type_is_mb_unknown(tmp_path: Path) -> None:
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = (spec_id([(0x000B, 32)])
                                                  + agile_event(5, 0x8000ABCD, [(0x000B, bytes(32))], b"?"))
    f = by_id(run(tmp_path, files)[0])["MB.UNKNOWN"]
    assert "0x8000abcd" in f["expert"]


def test_one_quirk_finding_even_with_two_kinds(tmp_path: Path) -> None:
    report, _ = run(tmp_path, fixture_files("event-postcode.bin"))
    assert sum(f["id"] == "MB.QUIRK" for f in report["findings"]) == 1
