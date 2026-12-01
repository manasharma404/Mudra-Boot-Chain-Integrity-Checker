"""B4: PE parsing, the Authenticode hash, and witness W4 (boot programs on disk vs PCR 4).

Oracles: sbsign (it embeds the Authenticode hash in the signature it writes, and signing must not
change the hash) here; the firmware's own PCR 4 digests in tests/test_captures.py.
"""

from __future__ import annotations

import hashlib
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from bcic.parsers import pe
from bundles import fixture_files
from test_analyse import by_id
from test_eventlog import agile_event, spec_id
from test_rollover import run

STUBS = [Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub"), Path("/usr/lib/systemd/boot/efi/systemd-bootx64.efi")]
STUB = next((p for p in STUBS if p.exists()), None)
needs_stub = pytest.mark.skipif(STUB is None, reason="needs a systemd EFI binary (systemd-boot-efi)")
needs_sbsign = pytest.mark.skipif(shutil.which("sbsign") is None or shutil.which("openssl") is None,
                                  reason="needs sbsign and openssl")


def sign(src: Path, tmp: Path) -> Path:
    key, crt, out = tmp / "k.key", tmp / "k.crt", tmp / "signed.efi"
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=bcic test signer", "-keyout", str(key), "-out", str(crt)],
                   check=True, capture_output=True, timeout=60)
    subprocess.run(["sbsign", "--key", str(key), "--cert", str(crt), "--output", str(out), str(src)],
                   check=True, capture_output=True, timeout=60)
    return out


@needs_stub
@needs_sbsign
def test_authenticode_matches_sbsign(tmp_path: Path) -> None:
    unsigned = STUB.read_bytes()
    signed = sign(STUB, tmp_path).read_bytes()
    a, b = pe.parse(unsigned), pe.parse(signed)
    assert a.problems == [] and b.problems == []
    assert a.signatures == [] and len(b.signatures) == 1 and b.signatures[0].type == 2
    ha, hb = a.authenticode(unsigned), b.authenticode(signed)
    assert ha == hb                                  # the signature is outside the hash
    assert hb in b.signatures[0].data                # sbsign put this very hash in the signature


@needs_stub
def test_pe_basics() -> None:
    data = STUB.read_bytes()
    img = pe.parse(data)
    assert img.magic in (pe.PE32, pe.PE32_PLUS) and img.machine
    assert img.ranges[0][0] == 0
    assert len(img.authenticode(data, "sha1")) == 20 and len(img.authenticode(data, "sha384")) == 48


def test_not_a_pe() -> None:
    assert pe.parse(b"").problems and pe.parse(b"hello" * 20).problems
    assert pe.parse(b"MZ" + bytes(100)).authenticode(b"MZ" + bytes(100)) is None


@needs_stub
def test_hostile_pe_never_raises() -> None:
    data = STUB.read_bytes()
    rng = random.Random("bcic:pe")
    for n in list(range(0, 1024, 3)) + list(range(1024, len(data), 4099)):
        pe.parse(data[:n]).authenticode(data[:n])
    for _ in range(300):
        buf = bytearray(data[:8192])
        for _ in range(rng.randint(1, 8)):
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        img = pe.parse(bytes(buf))
        img.authenticode(bytes(buf))


# --- W4 on synthetic bundles ----------------------------------------------------------------------

def image_event(path: str | None, digest: bytes) -> bytes:
    dp = b""
    if path:
        name = path.encode("utf-16-le") + b"\0\0"
        dp = struct.pack("<BBH", 4, 4, 4 + len(name)) + name
    dp += struct.pack("<BBH", 0x7F, 0xFF, 4)
    body = struct.pack("<QQQQ", 0x1000, 0x2000, 0, len(dp)) + dp
    return agile_event(4, 0x80000003, [(0x000B, digest)], body)


def w4_files(efi_bytes: bytes, on_disk: bytes, path: str | None = "\\EFI\\test\\boot.efi") -> dict[str, bytes]:
    img = pe.parse(efi_bytes)
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = spec_id([(0x000B, 32)]) + image_event(path, img.authenticode(efi_bytes))
    files["esp/files/EFI/test/boot.efi"] = on_disk
    return files


@needs_stub
def test_w4_same_program(tmp_path: Path) -> None:
    data = STUB.read_bytes()
    f = by_id(run(tmp_path, w4_files(data, data))[0])["W4.ESP"]
    assert f["severity"] == "green" and "EFI/test/boot.efi" in str(f["evidence"])


@needs_stub
def test_w4_found_by_hash_without_a_path(tmp_path: Path) -> None:
    data = STUB.read_bytes()
    assert by_id(run(tmp_path, w4_files(data, data, path=None))[0])["W4.ESP"]["severity"] == "green"


@needs_stub
def test_w4_file_changed_since_boot(tmp_path: Path) -> None:
    data = STUB.read_bytes()
    changed = bytearray(data)
    s = pe.parse(data).ranges[-1]
    changed[s[0] + 10] ^= 0xFF                       # a byte inside the hashed code
    f = by_id(run(tmp_path, w4_files(data, bytes(changed)))[0])["W4.ESP"]
    assert f["severity"] == "amber" and "\\EFI\\test\\boot.efi" in f["expert"]


@needs_stub
def test_w4_unchanged_copy_does_not_hide_a_changed_booted_file(tmp_path: Path) -> None:
    data = STUB.read_bytes()
    changed = bytearray(data)
    s = pe.parse(data).ranges[-1]
    changed[s[0] + 10] ^= 0xFF
    files = w4_files(data, bytes(changed))
    files["esp/files/EFI/BOOT/BOOTX64.EFI"] = data   # an identical fallback copy of what booted
    f = by_id(run(tmp_path, files)[0])["W4.ESP"]
    assert f["severity"] == "amber" and "EFI/BOOT/BOOTX64.EFI" in str(f["evidence"])


@needs_stub
def test_w4_not_on_the_esp(tmp_path: Path) -> None:
    data = STUB.read_bytes()
    files = w4_files(data, b"MZ not this one")
    files["eventlog/binary_bios_measurements"] = spec_id([(0x000B, 32)]) + image_event("\\EFI\\gone.efi", hashlib.sha256(b"x").digest())
    assert by_id(run(tmp_path, files)[0])["W4.ESP"]["severity"] == "info"


@needs_stub
def test_w4_kernel_replaced_since_boot(tmp_path: Path) -> None:
    # Seen on the teammate's laptop: the booted kernel (loaded from memory, no path) is no longer on
    # the ESP, and the vmlinuz there matches no measurement: an update waiting for a restart.
    data = STUB.read_bytes()
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = spec_id([(0x000B, 32)]) + image_event(None, hashlib.sha256(b"old kernel").digest())
    files["esp/files/vmlinuz-linux"] = data
    f = by_id(run(tmp_path, files)[0])["W4.ESP"]
    assert f["severity"] == "amber" and "vmlinuz-linux" in f["expert"]
    assert any("next boot" in e["value"] for e in f["evidence"])
    assert "not on the ESP" not in f["expert"]                 # the replaced kernel is told once, as replaced


@needs_stub
def test_w4_firmware_program_is_not_missing(tmp_path: Path) -> None:
    # The teammate's Dell: event 43 comes from the firmware volume (device path 4/7 then 4/6).
    data = STUB.read_bytes()
    h = pe.parse(data).authenticode(data)
    dp = (struct.pack("<BBH", 4, 7, 20) + bytes(16) + struct.pack("<BBH", 4, 6, 20) + bytes(16)
          + struct.pack("<BBH", 0x7F, 0xFF, 4))
    fw = agile_event(4, 0x80000003, [(0x000B, hashlib.sha256(b"dell").digest())],
                     struct.pack("<QQQQ", 0x1000, 0x2000, 0, len(dp)) + dp)
    files = w4_files(data, data)
    files["eventlog/binary_bios_measurements"] = spec_id([(0x000B, 32)]) + fw + image_event("\\EFI\\test\\boot.efi", h)
    f = by_id(run(tmp_path, files)[0])["W4.ESP"]
    assert f["severity"] == "green"
    assert "1 of 1 PCR 4 programs from disk" in f["expert"] and "built into the firmware" in f["expert"]
    assert "not on the ESP" not in f["expert"]
