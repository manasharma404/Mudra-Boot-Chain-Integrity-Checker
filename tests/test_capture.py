"""B2d: the collector and `bcic capture`.

Real hardware is not available here, so these run the collector in a container or CI runner:
it must read what exists, explain every gap in errors.txt, and write a bundle that loads and
analyses. The sandbox itself (systemd-run) is checked by a person on a real machine
(docs/TESTING.md, "Checks only a person can run").
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from bcic import bundle, cli
from bcic.report import analyse

ROOT = Path(__file__).resolve().parent.parent
COLLECTOR = ROOT / "lib" / "collect" / "collect.sh"
root_only = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root")


def test_capture_refuses_without_root(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    assert cli.capture_cmd(["-o", str(tmp_path / "b")]) == cli.EXIT_NOT_ROOT
    assert "sudo bin/bcic capture" in capsys.readouterr().err


def test_capture_needs_an_output_folder() -> None:
    assert cli.capture_cmd([]) == cli.EXIT_USAGE


def test_check_refuses_without_root(monkeypatch, capsys) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    assert cli.main(["check"]) == cli.EXIT_NOT_ROOT
    assert "sudo bin/bcic check" in capsys.readouterr().err


@root_only
def test_check_captures_analyses_and_cleans_up(tmp_path: Path, monkeypatch, capsys) -> None:
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    code = cli.check_cmd(["--json", "--no-sandbox"])
    report = json.loads(capsys.readouterr().out)                  # stdout is the report and nothing else
    assert code in (0, 1, 2, 3) and report["verdict"]["severity"]
    assert list(tmp_path.iterdir()) == []                         # the temporary bundle is gone


def test_collector_refuses_without_root(tmp_path: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("running as root")
    r = subprocess.run(["bash", str(COLLECTOR), str(tmp_path / "b")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 77


@root_only
def test_collector_writes_a_bundle_that_analyses(tmp_path: Path) -> None:
    out = tmp_path / "b"
    r = subprocess.run(["bash", str(COLLECTOR), str(out)], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    man = json.loads((out / "manifest.json").read_text())
    assert man["format"] == "bcic-bundle" and man["version"] == 1 and man["tool"].startswith("bcic-collect")
    b = bundle.load(out)
    assert not b.fatal
    assert [i for i in b.issues if i.id == "COL.CHECKSUM"] == []
    report, code = analyse(out)
    assert code in (0, 1, 2)
    if not (Path("/sys/firmware/efi").is_dir()):
        assert any(f["id"] == "COL.NOEFI" for f in report["findings"])


@root_only
def test_collector_refuses_a_non_empty_folder(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("x")
    r = subprocess.run(["bash", str(COLLECTOR), str(tmp_path)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 73 and (tmp_path / "keep.txt").exists()


@root_only
def test_capture_command_without_systemd(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "sandbox_available", lambda: False)
    assert cli.capture_cmd(["-o", str(tmp_path / "b"), "--redact"]) == cli.EXIT_GREEN
    man = json.loads((tmp_path / "b" / "manifest.json").read_text())
    assert man["redacted"] is True and man["sandbox"] == "none"
    assert not (tmp_path / "b" / "system" / "cmdline.txt").exists()


def test_sandbox_command_has_every_protection(monkeypatch, tmp_path: Path) -> None:
    seen = {}
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(cli, "sandbox_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda cmd, timeout: seen.setdefault("cmd", cmd) and
                        subprocess.CompletedProcess(cmd, 0))
    assert cli.capture_cmd(["-o", str(tmp_path / "b")]) == cli.EXIT_GREEN
    cmd = " ".join(seen["cmd"])
    for prop in ("ProtectKernelTunables=yes", "ProtectSystem=strict", "PrivateNetwork=yes",
                 "NoNewPrivileges=yes", f"ReadWritePaths={(tmp_path / 'b').resolve()}"):
        assert prop in cmd
    assert seen["cmd"][0] == "systemd-run" and "collect.sh" in cmd


# --- COL.READONLY: the collector's own view of the efivarfs mount -----------------------------------

@pytest.mark.parametrize("mount,severity", [(b"ro,nosuid,nodev,noexec,relatime\n", "green"),
                                            (b"rw,nosuid,nodev,noexec,relatime\n", "info"),
                                            (None, None)])
def test_readonly_evidence(tmp_path: Path, mount, severity) -> None:
    from bundles import complete, fixture_files, write_dir
    files = fixture_files()
    if mount is not None:
        files["system/efivars-mount.txt"] = mount
    report, _ = analyse(write_dir(tmp_path / "b", complete(files, sandbox="systemd-run ProtectSystem=strict")))
    found = {f["id"]: f for f in report["findings"]}
    if severity is None:
        assert "COL.READONLY" not in found
    else:
        assert found["COL.READONLY"]["severity"] == severity
        assert "wording pending" not in found["COL.READONLY"]["title"]
        assert any("ProtectSystem=strict" in e["value"] for e in found["COL.READONLY"]["evidence"])
