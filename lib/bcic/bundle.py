"""Load a capture bundle (format v1, docs/ARCHITECTURE.md): a directory or a .tar.gz of one.

A bundle is untrusted input. Archives are read into memory, never extracted to disk; links,
devices and paths outside the bundle are skipped, and every file has a size cap. SHA256SUMS is
checked so a file changed after capture is noticed. What could not be read becomes a collection
issue (COL.* in docs/FINDINGS.md) that the findings layer turns into a Finding with its wording.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from bcic.parsers import efivar

FORMAT = "bcic-bundle"
VERSION = 1
MAX_FILE = 300 * 1024 * 1024      # quick-capture copies ESP files up to 128 MB, 256 MB in all
MAX_TOTAL = 600 * 1024 * 1024
CORE_FILES = ("eventlog/binary_bios_measurements",)

_PCR_LINE = re.compile(r"^\s*(\d+)\s+([0-9a-fA-F]+)\s*$")
_PCRREAD_BANK = re.compile(r"^\s*([a-z0-9_]+):\s*$")
_PCRREAD_LINE = re.compile(r"^\s*(\d+)\s*:\s*0x([0-9a-fA-F]+)\s*$")


@dataclass
class Issue:
    id: str                  # COL.* finding id
    severity: str            # green | amber | red | info
    params: dict             # values for the wording's {placeholders}, and the evidence
    expert: str              # exact facts, for the expert view


@dataclass
class Bundle:
    path: str
    kind: str                                   # "directory" or "tarball"
    files: dict[str, bytes] = field(default_factory=dict)
    manifest: dict = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)

    @property
    def fatal(self) -> bool:
        """True when this is not a readable bundle at all: analysis should stop (exit 3)."""
        return any(i.id == "COL.BUNDLE" and i.severity == "red" for i in self.issues)

    def read(self, rel: str) -> bytes | None:
        return self.files.get(rel)

    def list(self, prefix: str) -> list[str]:
        return sorted(p for p in self.files if p.startswith(prefix))

    def errors(self) -> list[tuple[str, str]]:
        """errors.txt as (source, reason) pairs."""
        out = []
        for line in (self.read("errors.txt") or b"").decode("utf-8", "replace").splitlines():
            if line.strip():
                source, _, reason = line.partition("\t")
                out.append((source.strip(), reason.strip() or "unknown reason"))
        return out

    def efivars(self) -> dict[str, efivar.EfiVar]:
        """Variables by name (the first file wins if two vendors use one name)."""
        out: dict[str, efivar.EfiVar] = {}
        for rel in self.list("efivars/"):
            fname = rel.split("/", 1)[1]
            if "/" in fname or efivar.split_filename(fname) is None:
                continue
            var = efivar.parse(self.files[rel], fname)
            out.setdefault(var.name, var)
        return out

    def pcrs(self) -> dict[str, dict[int, bytes]]:
        """bank -> PCR index -> value, from pcrs/<bank>.txt, else pcrs/tpm2_pcrread.txt."""
        out: dict[str, dict[int, bytes]] = {}
        for rel in self.list("pcrs/"):
            bank = posixpath.basename(rel)[:-4] if rel.endswith(".txt") else None
            if not bank or bank == "tpm2_pcrread":
                continue
            values = {}
            for line in self.files[rel].decode("ascii", "replace").splitlines():
                m = _PCR_LINE.match(line)
                if m and len(m.group(2)) % 2 == 0:
                    values[int(m.group(1))] = bytes.fromhex(m.group(2))
            if values:
                out[bank] = values
        raw = self.read("pcrs/tpm2_pcrread.txt")
        if not out and raw:
            bank = None
            for line in raw.decode("ascii", "replace").splitlines():
                if m := _PCRREAD_BANK.match(line):
                    bank = m.group(1)
                    out.setdefault(bank, {})
                elif (m := _PCRREAD_LINE.match(line)) and bank and len(m.group(2)) % 2 == 0:
                    out[bank][int(m.group(1))] = bytes.fromhex(m.group(2))
            out = {k: v for k, v in out.items() if v}
        return out


def _clean(name: str) -> str | None:
    """A member name as a safe relative path inside the bundle, or None."""
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    norm = posixpath.normpath(name)
    if norm in (".", "") or norm.startswith("../") or norm == "..":
        return None
    return norm


def _strip_top(files: dict[str, bytes]) -> dict[str, bytes]:
    """quick-capture tarballs hold one folder, bcic-capture-<time>/; drop it."""
    tops = {p.split("/", 1)[0] for p in files}
    if len(tops) == 1 and all("/" in p for p in files):
        return {p.split("/", 1)[1]: v for p, v in files.items()}
    return files


def _read_tar(path: Path, b: Bundle, skipped: list[str]) -> None:
    total = 0
    try:
        with tarfile.open(path, "r:*") as tar:
            for m in tar:
                rel = _clean(m.name)
                if m.isdir():
                    continue
                if rel is None:
                    skipped.append(f"{m.name}: path outside the bundle")
                    continue
                if not m.isreg():
                    skipped.append(f"{rel}: not a regular file")
                    continue
                if m.size > MAX_FILE or total + m.size > MAX_TOTAL:
                    skipped.append(f"{rel}: over the size cap ({m.size} bytes)")
                    continue
                f = tar.extractfile(m)
                data = f.read(MAX_FILE + 1) if f else b""
                total += len(data)
                b.files[rel] = data
    except (tarfile.TarError, OSError, EOFError) as exc:
        b.issues.append(Issue("COL.BUNDLE", "red", {"reason": f"unreadable archive: {exc}"},
                              f"{path}: {exc}"))
        return
    b.files = _strip_top(b.files)
    skipped[:] = [s.split("/", 1)[1] if s.startswith("bcic-capture-") and "/" in s else s for s in skipped]


def _read_dir(root: Path, b: Bundle, skipped: list[str]) -> None:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                skipped.append(f"{os.path.relpath(os.path.join(dirpath, d), root)}: link")
                dirnames.remove(d)
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = Path(os.path.relpath(full, root)).as_posix()
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                skipped.append(f"{rel}: not a regular file")
                continue
            if st.st_size > MAX_FILE or total + st.st_size > MAX_TOTAL:
                skipped.append(f"{rel}: over the size cap ({st.st_size} bytes)")
                continue
            with open(full, "rb") as fh:
                b.files[rel] = fh.read(MAX_FILE + 1)
            total += st.st_size


def _check_manifest(b: Bundle) -> None:
    raw = b.read("manifest.json")
    reason = None
    if raw is None:
        reason = "manifest.json is missing"
    else:
        try:
            m = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            reason = f"manifest.json is not valid JSON: {exc}"
        else:
            if not isinstance(m, dict):
                reason = "manifest.json is not an object"
            elif m.get("format") != FORMAT:
                reason = f"format is {m.get('format')!r}, expected {FORMAT!r}"
            elif m.get("version") != VERSION:
                reason = f"version is {m.get('version')!r}, this bcic reads version {VERSION}"
            else:
                b.manifest = m
    if reason:
        b.issues.append(Issue("COL.BUNDLE", "red", {"reason": reason}, f"{b.path}: {reason}"))


def _check_sums(b: Bundle) -> None:
    raw = b.read("SHA256SUMS")
    if raw is None:
        b.issues.append(Issue("COL.CHECKSUM", "amber", {"changed": [], "added": [], "removed": [],
                                                         "reason": "SHA256SUMS is missing"},
                              "SHA256SUMS is missing: no file can be checked against the capture"))
        return
    listed: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            rel = _clean(parts[1].lstrip("*"))
            if rel:
                listed[rel] = parts[0].lower()
    present = set(b.files) - {"SHA256SUMS"}
    changed = sorted(p for p in present & set(listed)
                     if hashlib.sha256(b.files[p]).hexdigest() != listed[p])
    added = sorted(present - set(listed))
    removed = sorted(set(listed) - present)
    if changed or added or removed:
        b.issues.append(Issue(
            "COL.CHECKSUM", "amber",
            {"changed": changed, "added": added, "removed": removed,
             "reason": "the bundle differs from SHA256SUMS"},
            f"SHA256SUMS: {len(changed)} changed, {len(added)} added, {len(removed)} removed "
            f"of {len(listed)} listed"))


def load(path: str | os.PathLike) -> Bundle:
    p = Path(path)
    if p.is_dir():
        b = Bundle(str(p), "directory")
        skipped: list[str] = []
        _read_dir(p, b, skipped)
    elif p.is_file():
        b = Bundle(str(p), "tarball")
        skipped = []
        _read_tar(p, b, skipped)
        if b.fatal:
            return b
    else:
        b = Bundle(str(p), "missing")
        b.issues.append(Issue("COL.BUNDLE", "red", {"reason": "no such file or directory"},
                              f"{p}: no such file or directory"))
        return b

    if skipped:
        b.issues.append(Issue("COL.BUNDLE", "amber", {"reason": "parts were skipped as unsafe",
                                                       "skipped": skipped},
                              "skipped: " + "; ".join(skipped)))
    _check_manifest(b)
    if b.fatal:
        return b
    _check_sums(b)

    reported = set()
    for source, reason in b.errors():
        reported.add(source)
        b.issues.append(Issue("COL.MISSING", "info", {"source": source, "reason": reason},
                              f"errors.txt: {source}: {reason}"))
    for rel in CORE_FILES:
        if rel not in b.files and not any(s.endswith(rel.split("/")[-1]) for s in reported):
            b.issues.append(Issue("COL.MISSING", "info", {"source": rel, "reason": "not in the bundle"},
                                  f"{rel}: not in the bundle and not explained in errors.txt"))
    if b.manifest.get("efi") is False:
        b.issues.append(Issue("COL.NOEFI", "red", {}, "manifest.json: efi is false"))
    return b
