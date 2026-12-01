"""The signed knowledge pack: verification, tampering, and choosing a newer pack."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from bcic import cli, knowledge
from bcic.report import analyse
from bundles import complete, fixture_files, write_dir
from test_analyse import by_id

ROOT = Path(__file__).resolve().parent.parent
SIGN = ROOT / "tools" / "knowledge-sign.py"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(knowledge, "_chosen", None)
    monkeypatch.delenv("BCIC_KNOWLEDGE", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", "/nonexistent-bcic-test")


def signed_copy(tmp: Path, version: str) -> tuple[Path, str]:
    """A copy of the shipped pack signed with a throwaway key: (folder, public key)."""
    key = tmp / "k.pem"
    pub = subprocess.run([sys.executable, str(SIGN), "--new-key", str(key)], check=True,
                         capture_output=True, text=True).stdout.strip()
    pack = tmp / "pack"
    shutil.copytree(knowledge.SHIPPED, pack)
    subprocess.run([sys.executable, str(SIGN), "--key", str(key), "--version", version, str(pack)],
                   check=True, capture_output=True)
    return pack, pub


def test_the_shipped_pack_verifies() -> None:
    pack = knowledge.verify(knowledge.SHIPPED)
    assert pack.valid, pack.problems
    assert pack.version and cli.main(["knowledge", "verify"]) == cli.EXIT_GREEN


def test_any_change_is_caught(tmp_path: Path) -> None:
    pack, pub = signed_copy(tmp_path, "2026-12-01")
    assert knowledge.verify(pack, pub).valid
    certs = pack / "microsoft-certs.json"
    certs.write_text(certs.read_text().replace("2026-06-24", "2036-06-24", 1))   # move an expiry date
    assert any("changed since" in p for p in knowledge.verify(pack, pub).problems)
    (pack / "extra.json").write_text("{}")
    assert any("not in the signed manifest" in p for p in knowledge.verify(pack, pub).problems)
    assert not knowledge.verify(pack).valid                         # another key never verifies it
    assert cli.main(["knowledge", "verify", str(pack)]) == cli.EXIT_RED


def test_a_newer_valid_pack_is_used_and_a_bad_one_never(tmp_path: Path, monkeypatch) -> None:
    pack, pub = signed_copy(tmp_path, "2099-01-01")
    monkeypatch.setattr(knowledge, "PUBLIC_KEY", pub)            # pretend this is bcic's key
    monkeypatch.setattr(knowledge, "SHIPPED", tmp_path / "shipped-missing")
    monkeypatch.setenv("BCIC_KNOWLEDGE", str(pack))
    assert knowledge.active().path == pack and knowledge.active().version == "2099-01-01"
    monkeypatch.setattr(knowledge, "_chosen", None)
    (pack / "nist-ir8547.json").write_text("{}")                  # now it fails: never chosen
    assert knowledge.active().path != pack


def test_report_says_the_pack_is_authentic(tmp_path: Path) -> None:
    report, _ = analyse(write_dir(tmp_path / "b", complete(fixture_files())))
    f = by_id(report)["KN.PACK"]
    assert f["severity"] == "green" and "wording pending" not in f["title"]
    assert report["knowledge"]["signature"] == "valid"
