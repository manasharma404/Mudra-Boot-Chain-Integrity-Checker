"""PE/COFF images (boot programs): the Authenticode hash and the certificate table.

The Authenticode hash is the fingerprint Secure Boot and measured boot use for a program: a hash
of the file that skips the parts a signature changes (the checksum, the certificate-table pointer
and the certificate table itself). Firmware extends exactly this hash into PCR 4 for every boot
program it runs, which makes the firmware our oracle (witness W4).

Source: Microsoft, "Windows Authenticode Portable Executable Signature Format", and the PE format
documentation. Hash order: bytes 0 .. checksum; skip the 4-byte checksum; up to the Certificate
Table data-directory entry (index 4); skip its 8 bytes; up to SizeOfHeaders; then every section
with raw data, sorted by PointerToRawData; then any bytes after the last section, up to
file size - certificate table size. Never raises on malformed input.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

PE32, PE32_PLUS = 0x10B, 0x20B
CERT_DIR = 4
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


@dataclass
class Signature:
    revision: int
    type: int
    data: bytes          # PKCS#7 SignedData for type 2


@dataclass
class PeImage:
    ranges: list[tuple[int, int]] = field(default_factory=list)   # (start, end) byte ranges hashed, in order
    signatures: list[Signature] = field(default_factory=list)
    machine: int = 0
    magic: int = 0
    problems: list[str] = field(default_factory=list)

    def authenticode(self, data: bytes, algorithm: str = "sha256") -> bytes | None:
        if self.problems and not self.ranges:
            return None
        h = hashlib.new(algorithm)
        for start, end in self.ranges:
            h.update(data[start:end])
        return h.digest()


def _u16(d: bytes, o: int) -> int:
    return struct.unpack_from("<H", d, o)[0]


def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def parse(data: bytes) -> PeImage:
    img = PeImage()
    n = len(data)
    if n < 64 or data[:2] != b"MZ":
        img.problems.append("not a PE image (no MZ header)")
        return img
    pe = _u32(data, 0x3C)
    if pe + 24 > n or data[pe:pe + 4] != b"PE\0\0":
        img.problems.append(f"PE signature missing at offset {pe}")
        return img
    img.machine = _u16(data, pe + 4)
    nsections = _u16(data, pe + 6)
    opt_size = _u16(data, pe + 20)
    opt = pe + 24
    if opt + 2 > n:
        img.problems.append("optional header runs past the file")
        return img
    img.magic = _u16(data, opt)
    if img.magic == PE32:
        dirs_count_at, dirs_at = opt + 92, opt + 96
    elif img.magic == PE32_PLUS:
        dirs_count_at, dirs_at = opt + 108, opt + 112
    else:
        img.problems.append(f"unknown optional-header magic 0x{img.magic:x}")
        return img
    if dirs_count_at + 4 > n or opt + 64 + 4 > n:
        img.problems.append("optional header runs past the file")
        return img
    checksum_at = opt + 64
    size_of_headers = _u32(data, opt + 60)
    ndirs = _u32(data, dirs_count_at)
    cert_entry = dirs_at + CERT_DIR * 8
    has_cert_dir = ndirs > CERT_DIR and cert_entry + 8 <= min(n, opt + opt_size)
    cert_off, cert_size = (_u32(data, cert_entry), _u32(data, cert_entry + 4)) if has_cert_dir else (0, 0)
    if size_of_headers > n or size_of_headers < checksum_at + 4:
        img.problems.append(f"SizeOfHeaders {size_of_headers} is not plausible for a {n}-byte file")
        return img

    ranges = [(0, checksum_at)]
    if has_cert_dir:
        ranges += [(checksum_at + 4, cert_entry), (cert_entry + 8, size_of_headers)]
    else:
        ranges.append((checksum_at + 4, size_of_headers))

    sec_table = opt + opt_size
    if sec_table + 40 * nsections > n:
        img.problems.append("section table runs past the file")
        return img
    sections = []
    for i in range(nsections):
        s = sec_table + 40 * i
        raw_size, raw_ptr = _u32(data, s + 16), _u32(data, s + 20)
        if raw_size:
            if raw_ptr + raw_size > n:
                img.problems.append(f"section {data[s:s + 8].rstrip(b'\0')!r} runs past the file")
                return img
            sections.append((raw_ptr, raw_size))
    hashed = size_of_headers
    for ptr, size in sorted(sections):
        ranges.append((ptr, ptr + size))
        hashed += size
    if cert_size and (cert_off + cert_size > n or cert_off < hashed):
        img.problems.append(f"certificate table {cert_off}+{cert_size} is outside the file's tail")
        cert_size = 0
    if n > hashed:
        end = n - cert_size
        if end > hashed:
            ranges.append((hashed, end))
    img.ranges = ranges

    if cert_size:
        off, end = cert_off, cert_off + cert_size
        while off + 8 <= end:
            length, rev, ctype = struct.unpack_from("<IHH", data, off)
            if length < 8 or off + length > end:
                img.problems.append(f"WIN_CERTIFICATE at {off} has bad length {length}")
                break
            img.signatures.append(Signature(rev, ctype, data[off + 8:off + length]))
            off += (length + 7) & ~7
    return img
