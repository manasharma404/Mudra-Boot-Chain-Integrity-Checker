"""H3-lite attestation against a real TPM 2.0 implementation (swtpm), never this machine's TPM.

A fresh swtpm has PCRs 0-7 all zero, so an event log holding only its header (EV_NO_ACTION, never
extended) replays to exactly what the TPM quotes. Adding one event to the log must break the match.
"""

from __future__ import annotations

import hashlib
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from bcic import attest
from bcic.parsers.eventlog import parse
from bcic.replay import replay
from test_eventlog import agile_event, spec_id

needs_swtpm = pytest.mark.skipif(shutil.which("swtpm") is None or shutil.which("tpm2_quote") is None,
                                 reason="needs swtpm and tpm2-tools")
HEADER_ONLY = spec_id([(0x000B, 32)])


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def swtpm(tmp_path: Path):
    """A throwaway software TPM on localhost; yields the TCTI string for tpm2-tools."""
    state = tmp_path / "tpmstate"
    state.mkdir()
    port = free_port()
    ctrl = port + 1                       # tpm2-tss's swtpm TCTI expects the control channel here
    proc = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
                             "--server", f"type=tcp,port={port},bindaddr=127.0.0.1",
                             "--ctrl", f"type=tcp,port={ctrl},bindaddr=127.0.0.1",
                             "--flags", "not-need-init,startup-clear"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"swtpm:host=127.0.0.1,port={port}"
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def quoted(tmp_path: Path, swtpm: str):
    nonce = bytes.fromhex(attest.new_nonce())
    qdir = tmp_path / "quote"
    attest.make_quote(nonce, qdir, env={"TPM2TOOLS_TCTI": swtpm})
    return qdir, nonce


@needs_swtpm
def test_a_genuine_quote_verifies(quoted) -> None:
    qdir, nonce = quoted
    assert sorted(p.name for p in qdir.iterdir()) == sorted(attest.FILES)      # the TPM work folder is gone
    res = attest.verify(qdir, nonce, replay(parse(HEADER_ONLY)))
    assert res.signed and res.fresh and res.selection_ok and res.replay_ok and res.ok, res.notes
    assert res.attest.selection == {"sha256": list(range(8))}
    assert res.quoted_digest == hashlib.sha256(bytes(32 * 8)).hexdigest()
    assert res.cross_check.startswith("tpm2_checkquote agrees"), res.cross_check


@needs_swtpm
def test_a_replayed_quote_is_refused(quoted) -> None:
    qdir, _ = quoted
    res = attest.verify(qdir, bytes.fromhex(attest.new_nonce()), replay(parse(HEADER_ONLY)))
    assert res.signed and not res.fresh and not res.ok


@needs_swtpm
def test_an_edited_quote_is_refused(quoted) -> None:
    qdir, nonce = quoted
    msg = bytearray((qdir / "quote.msg").read_bytes())
    msg[-1] ^= 0x01                                              # change the quoted PCR digest
    (qdir / "quote.msg").write_bytes(bytes(msg))
    res = attest.verify(qdir, nonce, replay(parse(HEADER_ONLY)))
    assert not res.signed and not res.ok


@needs_swtpm
def test_another_key_is_refused(quoted, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    qdir, nonce = quoted
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    (qdir / "ak.pem").write_bytes(other.public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    assert not attest.verify(qdir, nonce, replay(parse(HEADER_ONLY))).signed


@needs_swtpm
def test_a_log_that_is_not_the_quoted_one_is_refused(quoted) -> None:
    qdir, nonce = quoted
    forged = HEADER_ONLY + agile_event(7, 0x80000001, [(0x000B, hashlib.sha256(b"x").digest())], b"x")
    res = attest.verify(qdir, nonce, replay(parse(forged)))
    assert res.signed and res.fresh and res.replay_ok is False and not res.ok


def test_hostile_quote_bytes_never_raise() -> None:
    for data in (b"", b"\xff\x54\x43\x47", b"\xff\x54\x43\x47\x80\x18" + b"\xff" * 40, bytes(200)):
        a = attest.parse_attest(data)
        assert a.problems or not a.magic_ok


def test_nonce_input() -> None:
    n = attest.new_nonce()
    assert attest.read_nonce(n) == bytes.fromhex(n)
    with pytest.raises(ValueError):
        attest.read_nonce("abcd")                                   # too short to be a challenge


# --- the command line: challenge, quote (root only), verify into a full report ----------------------------

def test_challenge_and_quote_refusals(tmp_path, monkeypatch, capsys) -> None:
    import os
    from bcic import cli
    assert cli.main(["attest", "challenge", "-o", str(tmp_path / "n.txt")]) == 0
    nonce = (tmp_path / "n.txt").read_text().strip()
    assert len(bytes.fromhex(nonce)) == 32
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    assert cli.main(["attest", "quote", "--nonce", nonce, "-o", str(tmp_path / "q")]) == cli.EXIT_NOT_ROOT
    assert "sudo bcic attest quote" in capsys.readouterr().err
    assert cli.main(["attest", "verify", str(tmp_path), "--nonce", nonce]) == cli.EXIT_COULD_NOT_ANALYSE
    assert cli.main(["attest", "verify", str(tmp_path), "--nonce", "zz"]) == cli.EXIT_USAGE


@needs_swtpm
def test_verify_makes_a_report_with_witness_w9(quoted, tmp_path) -> None:
    import json
    import jsonschema
    from bcic import cli
    from bundles import complete, fixture_files, write_dir
    from test_analyse import SCHEMA, by_id
    qdir, nonce = quoted
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = HEADER_ONLY      # what the fresh software TPM recorded
    write_dir(qdir / "bundle", complete(files))
    out = tmp_path / "r.json"
    cli.main(["attest", "verify", str(qdir), "--nonce", nonce.hex(), "--json", "-o", str(out)])
    report = json.loads(out.read_text())
    jsonschema.validate(report, SCHEMA)
    ids = by_id(report)
    assert ids["AT.QUOTE"]["severity"] == "green" and ids["AT.REPLAY"]["severity"] == "green"
    assert ids["AT.KEY"]["severity"] == "info" and report["attestation"]["verified"] is True
    w9 = next(w for w in report["witnesses"] if w["id"] == "W9")
    assert w9["agree"] is True
    for f in ("AT.QUOTE", "AT.REPLAY", "AT.KEY"):
        assert "wording pending" not in ids[f]["title"]
    # The same quote with another start's log: the report is not what the TPM signed.
    files["eventlog/binary_bios_measurements"] = fixture_files()["eventlog/binary_bios_measurements"]
    write_dir(tmp_path / "other", complete(files))
    shutil.copytree(tmp_path / "other", qdir / "bundle", dirs_exist_ok=True)
    code = cli.main(["attest", "verify", str(qdir), "--nonce", nonce.hex(), "--json", "-o", str(out)])
    report = json.loads(out.read_text())
    assert code == cli.EXIT_RED and by_id(report)["AT.REPLAY"]["severity"] == "red"
    assert next(w for w in report["witnesses"] if w["id"] == "W9")["agree"] is False


@needs_swtpm
def test_a_bundle_without_an_event_log_proves_nothing(quoted) -> None:
    qdir, nonce = quoted
    res = attest.verify(qdir, nonce, None)
    assert res.signed and res.fresh and res.replay_ok is False and not res.ok
    assert "no event log" in res.notes[-1]
