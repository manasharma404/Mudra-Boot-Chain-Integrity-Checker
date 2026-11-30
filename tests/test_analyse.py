"""B1d: findings, wording, the first checks, the report and its views."""

from __future__ import annotations

import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

from bcic import findings as F
from bcic.report import analyse
from bcic.views import expert, plain
from bundles import (GLOBAL, complete, efivar_file, esl_x509, fixture_files, write_dir)
from test_esl import make_cert

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schema" / "report.schema.json").read_text(encoding="utf-8"))
CATALOGUE = set(re.findall(r"^\| `([A-Z0-9.]+)`", (ROOT / "docs" / "FINDINGS.md").read_text(encoding="utf-8"), re.M))
LOGS = sorted((ROOT / "fixtures" / "eventlog").glob("*.bin"))

SECUREBOOT = f"efivars/SecureBoot-{GLOBAL}"
SETUPMODE = f"efivars/SetupMode-{GLOBAL}"
PK = f"efivars/PK-{GLOBAL}"


def run(tmp_path: Path, files: dict[str, bytes], **manifest_over):
    return analyse(write_dir(tmp_path / "b", complete(files, **manifest_over)))


def by_id(report: dict) -> dict[str, dict]:
    return {f["id"]: f for f in report["findings"]}


# --- wording ------------------------------------------------------------------------------------

def test_texts_render_placeholders_and_variants() -> None:
    texts = F.Texts({"X.Y": {"title": "T", "plain": "Read {source}: {reason}.", "fix": []},
                     "X.Y@bad": {"title": "Bad", "plain": "b", "fix": ["do"], "draft": True}})
    w = texts.get("X.Y", params={"source": "PK"})
    assert (w.title, w.plain, w.status) == ("T", "Read PK: {reason}.", "final")
    assert texts.get("X.Y", "bad").status == "draft"


def test_missing_variant_never_borrows_the_base_wording() -> None:
    texts = F.Texts({"X.Y": {"title": "All good", "plain": "Fine.", "fix": []}})
    w = texts.get("X.Y", "bad")
    assert w.status == "pending"
    assert "All good" not in w.title


def test_real_texts_file_loads() -> None:
    texts = F.load_texts()
    assert texts.get("SB.STATE").title == "Secure Boot is on"
    for sev in ("green", "amber", "red", "unreadable"):
        assert texts.get("VERDICT", sev).status != "pending"


# --- report on every fixture-built bundle --------------------------------------------------------

@pytest.mark.parametrize("log", LOGS, ids=lambda p: p.name)
def test_fixture_bundle_report_validates_and_is_worded(tmp_path: Path, log: Path) -> None:
    report, code = run(tmp_path, fixture_files(log.name))
    jsonschema.validate(report, SCHEMA)
    ids = by_id(report)
    assert ids["MB.REPLAY"]["severity"] == "green"
    assert ids["MB.LOG"]["severity"] == "info"
    for f in report["findings"]:
        assert f["id"] in CATALOGUE, f["id"]
        assert "wording pending" not in f["title"], f["id"]
    assert code == {"green": 0, "amber": 1, "red": 2}[report["verdict"]["severity"]]


def test_verdict_is_worst_non_info(tmp_path: Path) -> None:
    # A log from a machine that booted with Secure Boot off, and the variable agrees (W1).
    # (Variable off but log on would be a red W1 disagreement instead.)
    files = fixture_files("event-arch-linux.bin")
    files[SECUREBOOT] = efivar_file(b"\x00", 6)
    report, code = run(tmp_path, files)
    assert report["verdict"]["severity"] == "amber" and code == 1
    assert report["verdict"]["counts"]["amber"] >= 1


# --- Secure Boot state ---------------------------------------------------------------------------

@pytest.mark.parametrize("sb,setup,severity", [(b"\x01", b"\x00", "green"),
                                               (b"\x00", b"\x00", "amber"),
                                               (b"\x00", b"\x01", "red")])
def test_sb_state(tmp_path: Path, sb, setup, severity) -> None:
    files = fixture_files()
    files[SECUREBOOT] = efivar_file(sb, 6)
    files[SETUPMODE] = efivar_file(setup, 6)
    f = by_id(run(tmp_path, files)[0])["SB.STATE"]
    assert f["severity"] == severity
    assert {e["label"] for e in f["evidence"]} >= {"SecureBoot", "SetupMode"}


def test_test_platform_key_is_red(tmp_path: Path) -> None:
    files = fixture_files()
    files[PK] = efivar_file(esl_x509(make_cert("DO NOT TRUST - AMI Test PK")))
    ids = by_id(run(tmp_path, files)[0])
    assert ids["SB.PK.TEST"]["severity"] == "red"
    assert ids["SB.PK.OWNER"]["severity"] == "info"


def test_pk_owner_maker_or_custom(tmp_path: Path) -> None:
    files = fixture_files()
    maker = make_cert("Dell Inc. Platform Key")
    files[PK] = efivar_file(esl_x509(maker))
    files[f"efivars/PKDefault-{GLOBAL}"] = efivar_file(esl_x509(maker), 6)
    owner = by_id(run(tmp_path / "a", files)[0])["SB.PK.OWNER"]
    assert owner["title"] == F.load_texts().get("SB.PK.OWNER").title
    files[PK] = efivar_file(esl_x509(make_cert("Platform Key")))
    custom = by_id(run(tmp_path / "b", files)[0])["SB.PK.OWNER"]
    assert custom["title"] == F.load_texts().get("SB.PK.OWNER", "custom").title
    assert "Platform Key" in custom["expert"]


# --- measured boot --------------------------------------------------------------------------------

def test_tampered_pcr_is_red(tmp_path: Path) -> None:
    files = fixture_files()
    lines = files["pcrs/sha256.txt"].decode().splitlines()
    lines[7] = "7 " + "00" * 32
    files["pcrs/sha256.txt"] = ("\n".join(lines) + "\n").encode()
    report, code = run(tmp_path, files)
    f = by_id(report)["MB.REPLAY"]
    assert f["severity"] == "red" and code == 2
    assert "PCR 7" in f["expert"]
    row = [r for r in report["pcrs"] if r["index"] == 7][0]
    assert row["status"] == "mismatch"


def test_no_event_log_is_red(tmp_path: Path) -> None:
    files = fixture_files()
    del files["eventlog/binary_bios_measurements"]
    ids = by_id(run(tmp_path, files)[0])
    assert ids["MB.LOG"]["severity"] == "red"
    assert "MB.REPLAY" not in ids


def test_error_separator_is_red(tmp_path: Path) -> None:
    from test_eventlog import agile_event, spec_id
    import hashlib
    blob = spec_id([(0x000B, 32)])
    blob += agile_event(0, 4, [(0x000B, hashlib.sha256(b"\xff" * 4).digest())], b"\xff\xff\xff\xff")
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = blob
    f = by_id(run(tmp_path, files)[0])["MB.SEPARATOR"]
    assert f["severity"] == "red"
    assert "PCR 0" in f["expert"]


# --- collection ------------------------------------------------------------------------------------

def test_col_findings_carry_their_params(tmp_path: Path) -> None:
    files = fixture_files()
    files["errors.txt"] = b"fwupdmgr\tnot installed\n"
    f = by_id(run(tmp_path, files)[0])["COL.MISSING"]
    assert f["severity"] == "info"
    assert "fwupdmgr" in f["plain"] and "not installed" in f["plain"]


def test_unreadable_bundle_exits_3_with_a_valid_report(tmp_path: Path) -> None:
    report, code = analyse(tmp_path / "nothing-here")
    assert code == 3
    jsonschema.validate(report, SCHEMA)
    assert by_id(report)["COL.BUNDLE"]["severity"] == "red"


# --- views and the command line ----------------------------------------------------------------------

def test_views_render(tmp_path: Path) -> None:
    report, _ = run(tmp_path, fixture_files())
    p = plain.render(report)
    assert report["verdict"]["title"] in p
    e = expert.render(report)
    assert "MB.REPLAY" in e and "PCR" in e and report["pcrs"][0]["actual"] in e


def test_cli_analyse(tmp_path: Path) -> None:
    b = write_dir(tmp_path / "b", complete(fixture_files()))
    env = {"PYTHONPATH": str(ROOT / "lib")}
    out = subprocess.run([sys.executable, "-m", "bcic", "analyse", str(b), "--json"],
                         capture_output=True, text=True, env=env, timeout=60)
    assert out.returncode in (0, 1, 2), out.stderr
    jsonschema.validate(json.loads(out.stdout), SCHEMA)
    target = tmp_path / "r.txt"
    out = subprocess.run([sys.executable, "-m", "bcic", "analyse", str(b), "--expert", "-o", str(target)],
                         capture_output=True, text=True, env=env, timeout=60)
    assert out.stdout == "" and "MB.REPLAY" in target.read_text(encoding="utf-8")
    bad = subprocess.run([sys.executable, "-m", "bcic", "analyse"], capture_output=True, text=True,
                         env=env, timeout=60)
    assert bad.returncode == 64


def test_every_event_in_pcrs_0_to_7_is_listed(tmp_path: Path) -> None:
    # Approved objective 1: report every event in PCRs 0 to 7. Oracle: our parser on the same log.
    from bcic.parsers.eventlog import parse
    files = fixture_files()
    report, _ = analyse(write_dir(tmp_path / "b", complete(files)))
    log = parse(files["eventlog/binary_bios_measurements"])
    want = [(e.index, e.pcr, e.type_name) for e in log.events if e.pcr <= 7]
    assert [(e["index"], e["pcr"], e["type"]) for e in report["events"]] == want and want
    assert any(e["description"].startswith("variable SecureBoot") for e in report["events"])
    text = expert.render(report)
    assert "EVENT LOG, PCRs 0-7" in text and text.count("\n  #") == len(want)
