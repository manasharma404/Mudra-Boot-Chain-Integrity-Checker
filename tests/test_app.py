"""B3: single-file report, the app window (with a stand-in pywebview), notifier and units."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

from bcic import app, cli
from bcic.views import html
from bundles import complete, fixture_files, write_dir

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def report() -> dict:
    return json.loads((ROOT / "schema" / "sample-report-red.json").read_text(encoding="utf-8"))


def tiny_ui(tmp: Path) -> Path:
    (tmp / "theme" / "fonts").mkdir(parents=True)
    (tmp / "theme" / "fonts" / "F.woff2").write_bytes(b"wOF2fake")
    (tmp / "theme" / "t.css").write_text('@font-face{src:url("fonts/F.woff2")} body{background:url(data:image/png;base64,AA)}')
    (tmp / "a.js").write_text("document.title = window.BCIC_REPORT.verdict.title; // </script> in a comment")
    (tmp / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (tmp / "index.html").write_text(
        '<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="theme/t.css">'
        '</head><body><img src="logo.svg" alt=""><script src="a.js"></script></body></html>')
    return tmp


def test_render_inlines_everything(tmp_path: Path, report) -> None:
    out = html.render(report, tiny_ui(tmp_path))
    assert "theme/t.css" not in out and 'src="a.js"' not in out and 'src="logo.svg"' not in out
    assert "data:font/woff2;base64," in out and "data:image/svg+xml;base64," in out
    assert "data:image/png;base64,AA" in out                     # existing data: URIs untouched
    assert out.index("window.BCIC_REPORT") < out.index("document.title")
    assert out.count("</script>") == out.count("<script")          # nothing broke out early


def test_only_the_app_window_gets_the_start_up_sound(tmp_path: Path, report) -> None:
    flag = "<script>window.BCIC_APP = true;</script>"
    ui = tiny_ui(tmp_path)
    assert flag not in html.render(report, ui)                               # a report file stays silent
    out = html.render(report, ui, app=True)
    assert out.index(flag) < out.index("document.title")                     # set before the UI's script runs


def test_the_page_carries_the_redacted_summary_and_the_window_can_save_it(tmp_path: Path, report) -> None:
    out = html.render(report, tiny_ui(tmp_path))
    summary = json.loads(re.search(r"window.BCIC_SUMMARY = (.*?);</script>", out, re.S).group(1))
    assert summary.startswith("## bcic ")
    saved = Path(app.Api(report, out_dir=tmp_path).save_summary())
    assert saved.read_text(encoding="utf-8") == summary and saved.suffix == ".md"


def test_report_json_cannot_close_the_script(tmp_path: Path, report) -> None:
    report["verdict"]["title"] = "</script><script>alert(1)</script>"
    out = html.render(report, tiny_ui(tmp_path))
    injected = re.search(r"<script>window.BCIC_REPORT = (.*?); window.BCIC_SUMMARY = ", out, re.S).group(1)
    assert json.loads(injected)["verdict"]["title"] == report["verdict"]["title"]
    assert "</script><script>alert" not in out


def test_real_ui_renders_offline(report) -> None:
    out = html.render(report, entry=html.entry_page())
    out = re.sub(r"<(style|script)\b.*?</\1>", "", out, flags=re.S)   # comments in CSS/JS are not links
    assert not re.search(r"""(href|src)=["'](?!data:|#|https?:)[^"']+["']""", out)
    assert "http://" not in out.replace("http://www.w3.org", "") and "https://" not in out.replace("https://fwupd", "")


def test_report_command(tmp_path: Path) -> None:
    b = write_dir(tmp_path / "b", complete(fixture_files()))
    target = tmp_path / "r.html"
    code = cli.report_cmd([str(b), "-o", str(target)])
    assert code in (0, 1, 2)
    assert "window.BCIC_REPORT" in target.read_text(encoding="utf-8")


def fake_webview(monkeypatch) -> dict:
    seen: dict = {}
    mod = types.SimpleNamespace(create_window=lambda *a, **k: seen.update(args=a, kw=k),
                                start=lambda: seen.update(started=True))
    monkeypatch.setitem(sys.modules, "webview", mod)
    return seen


def test_app_window(monkeypatch, tmp_path: Path, report) -> None:
    seen = fake_webview(monkeypatch)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report))
    assert app.run_app(path) == 0
    assert seen["started"] and seen["kw"]["background_color"] == "#000000"
    assert "window.BCIC_REPORT" in seen["kw"]["html"]
    assert "<script>window.BCIC_APP = true;</script>" in seen["kw"]["html"]   # the window plays the chime
    api = seen["kw"]["js_api"]
    api.out_dir = tmp_path
    exported = Path(api.export_html())
    assert exported.exists() and "window.BCIC_REPORT" in exported.read_text(encoding="utf-8")


def test_app_without_pywebview(monkeypatch, report, tmp_path: Path) -> None:
    monkeypatch.setitem(sys.modules, "webview", None)
    assert app.run_app(tmp_path / "x.json") == 69


def test_latest_report(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}")
    newer = tmp_path / "b.json"
    newer.write_text("{}")
    os.utime(newer, (2_000_000_000, 2_000_000_000))
    assert app.latest_report([tmp_path, tmp_path / "missing"]) == newer
    assert app.latest_report([tmp_path / "missing"]) is None


def fake_notify_send(tmp_path: Path, answer: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "notify-send"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tmp_path}/args"\necho {answer}\n')
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return bin_dir


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell stand-in")
def test_notify(monkeypatch, tmp_path: Path, report) -> None:
    monkeypatch.setenv("PATH", f"{fake_notify_send(tmp_path, 'open')}{os.pathsep}{os.environ['PATH']}")
    started = []
    monkeypatch.setattr(app, "spawn", started.append)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report))
    assert app.notify(path, "bcic") == 0
    args = (tmp_path / "args").read_text().splitlines()
    assert report["verdict"]["title"] in args and "--action=open=Open report" in args
    assert "--urgency=critical" in args
    n = report["verdict"]["counts"]["amber"] + report["verdict"]["counts"]["red"]
    assert (f"{n} thing needs attention" if n == 1 else f"{n} things need attention") in args
    assert started == [["bcic", "app", str(path)]]


def test_notify_says_why_it_did_nothing(monkeypatch, tmp_path: Path, report, capsys) -> None:
    monkeypatch.setattr(app, "latest_report", lambda *a: None)
    assert app.notify(None, "bcic") == 0 and "no report yet" in capsys.readouterr().err
    monkeypatch.setattr(shutil, "which", lambda name: None)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report))
    assert app.notify(path, "bcic") == 69 and "notify-send is missing" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="needs systemd-analyze")
def test_unit_verifies(tmp_path: Path) -> None:
    fake = tmp_path / "bcic"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    unit = (ROOT / "packaging" / "systemd" / "bcic-collect.service").read_text().replace("/usr/bin/bcic", str(fake))
    (tmp_path / "bcic-collect.service").write_text(unit)
    r = subprocess.run(["systemd-analyze", "verify", str(tmp_path / "bcic-collect.service")],
                       capture_output=True, text=True, timeout=60)
    problems = [l for l in r.stderr.splitlines() if "bcic-collect" in l]
    assert r.returncode == 0 and not problems, r.stderr


def test_unit_has_every_protection() -> None:
    unit = (ROOT / "packaging" / "systemd" / "bcic-collect.service").read_text()
    for line in ("Type=oneshot", "ProtectKernelTunables=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/bcic",
                 "PrivateNetwork=yes", "NoNewPrivileges=yes", "ProtectHome=yes", "PrivateTmp=yes",
                 "SuccessExitStatus=1 2", "WantedBy=multi-user.target", "--redact"):
        assert line in unit
