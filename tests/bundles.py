"""Build small bundles (format v1) for tests, from the kit's fixtures."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from bcic.parsers.eventlog import parse
from bcic.replay import replay

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"

DB_FILE = "efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"


def fixture_files(log: str = "event-moklisttrusted.bin") -> dict[str, bytes]:
    """A plausible bundle: a fixture event log, the PCR values it replays to, and a db."""
    data = (FIXTURES / "eventlog" / log).read_bytes()
    r = replay(parse(data))
    files = {
        "eventlog/binary_bios_measurements": data,
        DB_FILE: (FIXTURES / "esl" / "db-efivar.bin").read_bytes(),
        "efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": b"\x06\x00\x00\x00\x01",
        "errors.txt": b"",
    }
    for bank, values in r.pcrs.items():
        lines = []
        for i in range(24):
            v = values.get(i, r.start_value(bank, i) if i < 17 or i == 23 else b"\xff" * r.sizes[bank])
            lines.append(f"{i} {v.hex().upper()}")
        files[f"pcrs/{bank}.txt"] = ("\n".join(lines) + "\n").encode()
    return files


X509_GUID = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")   # a5c059a1-94e4-4aa7-..., bytes_le
GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def esl_x509(der: bytes, owner: bytes = bytes(16)) -> bytes:
    """One EFI_SIGNATURE_LIST holding one X.509 certificate."""
    import struct
    size = 28 + 16 + len(der)
    return X509_GUID + struct.pack("<III", size, 0, 16 + len(der)) + owner + der


def efivar_file(data: bytes, attrs: int = 0x27) -> bytes:
    import struct
    return struct.pack("<I", attrs) + data


def manifest(**over) -> bytes:
    m = {"format": "bcic-bundle", "version": 1, "created_utc": "2026-11-30T11:19:53Z",
         "tool": "test", "boot_id": "test", "kernel": "6.0", "redacted": False, "efi": True, "tpm": True}
    m.update(over)
    return json.dumps(m, indent=2).encode()


def sums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(v).hexdigest()}  ./{k}\n"
                   for k, v in sorted(files.items())).encode()


def complete(files: dict[str, bytes], **manifest_over) -> dict[str, bytes]:
    out = dict(files)
    out["manifest.json"] = manifest(**manifest_over)
    out["SHA256SUMS"] = sums(out)
    return out


def write_dir(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def write_tar(path: Path, files: dict[str, bytes], top: str = "bcic-capture-test",
              extra: list[tarfile.TarInfo] | None = None) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for rel, data in files.items():
            info = tarfile.TarInfo(f"{top}/{rel}" if top else rel)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info, io.BytesIO(b"x" * info.size) if info.isreg() else None)
    return path
