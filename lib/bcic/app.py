"""Desktop window (pywebview) and login notification for the latest report.

The window shows ui/ with the report injected as window.BCIC_REPORT; its JS API offers
export_html() and open_bundle_folder(). Reports come from `bcic analyse --json`, by default the
newest one the boot service wrote.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

from bcic.views import html


def spawn(cmd: list[str]) -> None:
    """Start a program in the background (the app from a notification, a file manager)."""
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


REPORT_DIRS = [Path("/var/lib/bcic/reports"), Path.home() / ".local" / "share" / "bcic" / "reports"]


def latest_report(dirs: list[Path] | None = None) -> Path | None:
    found = [p for d in (dirs or REPORT_DIRS) if d.is_dir() for p in d.glob("*.json")]
    return max(found, key=lambda p: p.stat().st_mtime) if found else None


def load_report(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Api:
    """Methods the page can call as window.pywebview.api.<name>()."""

    def __init__(self, report: dict, out_dir: Path | None = None):
        self.report = report
        self.out_dir = out_dir or Path.home()

    def export_html(self) -> str:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        target = self.out_dir / f"bcic-report-{stamp}.html"
        target.write_text(html.render(self.report, entry=html.entry_page()), encoding="utf-8")
        return str(target)

    def save_summary(self) -> str:
        """The redacted Markdown summary as a file (when the window cannot use the clipboard)."""
        from bcic.views import markdown
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        target = self.out_dir / f"bcic-summary-{stamp}.md"
        target.write_text(markdown.render(self.report), encoding="utf-8")
        return str(target)

    def open_bundle_folder(self) -> str | None:
        path = Path(self.report.get("source", {}).get("path", ""))
        folder = path if path.is_dir() else path.parent
        if not folder.is_dir() or shutil.which("xdg-open") is None:
            return None
        spawn(["xdg-open", str(folder)])
        return str(folder)


def run_app(report_path: Path | None) -> int:
    try:
        import webview  # pywebview, the app's only extra dependency
    except ImportError:
        print("bcic app needs pywebview (Arch: pacman -S python-pywebview). "
              "Meanwhile: bcic report BUNDLE -o report.html", file=sys.stderr)
        return 69
    path = report_path or latest_report()
    if path is None:
        print("bcic app: no report found. Make one with: bcic analyse BUNDLE --json -o report.json",
              file=sys.stderr)
        return 64
    report = load_report(path)
    webview.create_window("Mudra", html=html.render(report, entry=html.entry_page(), app=True), js_api=Api(report),
                          background_color="#000000", width=1200, height=820, min_size=(720, 560))
    webview.start()
    return 0


def notify(report_path: Path | None, bcic: str = "bcic") -> int:
    path = report_path or latest_report()
    if path is None:                     # nothing to say yet (no boot report): no pop-up, a note for a person
        print("bcic notify: no report yet. The boot service writes one after each start; "
              "or give one: bcic notify REPORT.json", file=sys.stderr)
        return 0
    if shutil.which("notify-send") is None:
        print("bcic notify: notify-send is missing (Arch: pacman -S libnotify).", file=sys.stderr)
        return 69
    v = load_report(path)["verdict"]
    attention = v["counts"]["amber"] + v["counts"]["red"]
    body = (f"{attention} thing needs attention" if attention == 1 else f"{attention} things need attention") \
        if attention else v["plain"]
    urgency = {"red": "critical", "amber": "normal"}.get(v["severity"], "low")
    out = subprocess.run(["notify-send", "--app-name=Mudra", f"--urgency={urgency}",
                          "--action=open=Open report", v["title"], body],
                         capture_output=True, text=True).stdout.strip()
    if out == "open":
        spawn([bcic, "app", str(path)])
    return 0
