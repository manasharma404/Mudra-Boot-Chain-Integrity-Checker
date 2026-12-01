"""Single-file HTML report: the ui/ interface with its CSS, scripts, fonts and images inlined
and the report injected as window.BCIC_REPORT, so the file opens offline anywhere.

Renders only: the report is computed elsewhere.
"""

from __future__ import annotations

import base64
import json
import mimetypes
import re
from pathlib import Path

UI_DIR = Path(__file__).resolve().parents[3] / "ui"
TYPES = {".woff2": "font/woff2", ".woff": "font/woff", ".svg": "image/svg+xml", ".png": "image/png",
         ".jpg": "image/jpeg", ".webp": "image/webp", ".json": "application/json"}

LINK_CSS = re.compile(r"""<link\b[^>]*\brel=["']stylesheet["'][^>]*>""", re.I)
HREF = re.compile(r"""\bhref=["']([^"']+)["']""", re.I)
SCRIPT_SRC = re.compile(r"""<script\b([^>]*)\bsrc=["']([^"']+)["']([^>]*)>\s*</script>""", re.I)
IMG_SRC = re.compile(r"""(<(?:img|source|video)\b[^>]*\bsrc=["'])([^"']+)(["'])""", re.I)
CSS_URL = re.compile(r"""url\(\s*(["']?)([^"')]+)\1\s*\)""")


def _local(base: Path, ref: str) -> Path | None:
    if re.match(r"^[a-z][a-z0-9+.-]*:", ref, re.I) or ref.startswith(("//", "#")):
        return None                                   # data:, http:, anchors: leave as they are
    p = (base / ref.split("?")[0].split("#")[0]).resolve()
    return p if p.is_file() else None


def _data_uri(p: Path) -> str:
    mime = TYPES.get(p.suffix.lower()) or mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    return f"data:{mime};base64,{base64.b64encode(p.read_bytes()).decode()}"


def _css(p: Path) -> str:
    text = p.read_text(encoding="utf-8")
    return CSS_URL.sub(lambda m: f'url("{_data_uri(f)}")' if (f := _local(p.parent, m.group(2))) else m.group(0), text)


def report_script(report: dict | None) -> str:
    if report is None:
        return ""
    from bcic.views import markdown
    data = json.dumps(report, ensure_ascii=False).replace("<", "\\u003c")   # no </script> break-out
    try:
        summary = json.dumps(markdown.render(report), ensure_ascii=False).replace("<", "\\u003c")
    except (KeyError, TypeError, AttributeError):   # a partial report (could not analyse): no summary button
        summary = "null"
    return f"<script>window.BCIC_REPORT = {data}; window.BCIC_SUMMARY = {summary};</script>"


def render(report: dict | None, ui_dir: Path = UI_DIR, entry: str = "index.html", app: bool = False) -> str:
    """app=True marks the page as the Mudra window (it plays the start-up sound); files stay silent."""
    page = ui_dir / entry
    html = page.read_text(encoding="utf-8")

    def link(m: re.Match) -> str:
        h = HREF.search(m.group(0))
        f = _local(page.parent, h.group(1)) if h else None
        return f"<style>\n{_css(f)}\n</style>" if f else m.group(0)

    def script(m: re.Match) -> str:
        f = _local(page.parent, m.group(2))
        if not f:
            return m.group(0)
        body = f.read_text(encoding="utf-8").replace("</script", "<\\/script")   # f-string-free: Python 3.11
        return "<script" + m.group(1) + m.group(3) + ">\n" + body + "\n</script>"

    def media(m: re.Match) -> str:
        ref = m.group(2)
        f = _local(page.parent, ref)
        if f:
            return f"{m.group(1)}{_data_uri(f)}{m.group(3)}"
        if re.match(r"^[a-z][a-z0-9+.-]*:", ref, re.I) or ref.startswith(("//", "#")):
            return m.group(0)
        return f"{m.group(1)}{m.group(3)}"   # a local file that is not there (the optional intro clip)

    html = LINK_CSS.sub(link, html)
    html = SCRIPT_SRC.sub(script, html)
    html = IMG_SRC.sub(media, html)
    inject = report_script(report) + ("<script>window.BCIC_APP = true;</script>" if app else "")
    if inject:
        head = re.search(r"<head[^>]*>", html, re.I)
        html = html[:head.end()] + "\n" + inject + html[head.end():] if head else inject + html
    return html


def entry_page(ui_dir: Path = UI_DIR) -> str:
    """The report page; until the owner's index.html exists, the kit's hero page."""
    return "index.html" if (ui_dir / "index.html").exists() else "hero.html"
