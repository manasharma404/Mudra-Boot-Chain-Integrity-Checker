"""B4: crypto-agility (H6): banks, keys against NIST IR 8547, TPM algorithms."""

from __future__ import annotations

from pathlib import Path

import pytest

from bundles import GLOBAL, efivar_file, esl_x509, fixture_files
from test_analyse import by_id
from test_esl import make_cert
from test_rollover import der, run

GETCAP = "tpm/getcap-pcrs.txt"


@pytest.mark.parametrize("pcrs,severity,variant_word", [
    ("selected-pcrs:\n  - sha1: [ 0, 1, 2 ]\n  - sha256: [ 0, 1, 2 ]\n", "info", "SHA-1 is obsolete"),
    ("selected-pcrs:\n  - sha1: [ ]\n  - sha256: [ 0, 1, 2 ]\n", "info", "No SHA-1 bank"),
    ("selected-pcrs:\n  - sha1: [ 0, 1, 2 ]\n  - sha256: [ ]\n", "amber", "Only the SHA-1"),
])
def test_banks(tmp_path: Path, pcrs: str, severity: str, variant_word: str) -> None:
    files = fixture_files()
    files[GETCAP] = pcrs.encode()
    report, _ = run(tmp_path, files)
    f = by_id(report)["CA.BANKS"]
    assert f["severity"] == severity and variant_word in f["expert"]
    assert "wording pending" not in f["title"]


def test_keys_against_nist(tmp_path: Path) -> None:
    files = fixture_files()
    files[f"efivars/PK-{GLOBAL}"] = efivar_file(esl_x509(make_cert("Owner PK")))          # EC P-256
    files[f"efivars/KEK-{GLOBAL}"] = efivar_file(esl_x509(der("kek-2023")))
    report, _ = run(tmp_path, files)
    f = by_id(report)["CA.KEYS"]
    assert "EC-secp256r1" in f["expert"] and "RSA-2048" in f["expert"]
    assert "2030" in f["expert"] and "2035" in f["expert"]
    keys = report["agility"]["keys"]
    assert {k["store"] for k in keys} == {"PK", "KEK", "db"}
    assert all(k["nist"].startswith("quantum-vulnerable") for k in keys)
    assert "wording pending" not in f["title"]


def test_tpm_algorithms(tmp_path: Path) -> None:
    files = fixture_files()
    files["tpm/getcap-algorithms.txt"] = b"rsa:\n  value: 0x1\nsha256:\n  value: 0xB\necc:\n  value: 0x23\n"
    report, _ = run(tmp_path, files)
    assert report["agility"]["tpm_algorithms"] == ["rsa", "sha256", "ecc"]
    f = by_id(report)["CA.TPM.ALGS"]
    assert "None is a post-quantum" in f["expert"]


def test_no_agility_sources_no_crash(tmp_path: Path) -> None:
    files = fixture_files()
    for k in list(files):
        if k.startswith("efivars/"):
            del files[k]
    report, _ = run(tmp_path, files)
    assert report["agility"]["keys"] == []
