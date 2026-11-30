"""EFI signature lists: the format of PK, KEK, db, dbx and the MOK lists.

A signature database is a run of EFI_SIGNATURE_LISTs. Each list holds entries of one type and
one size: `SignatureType GUID[16], SignatureListSize u32, SignatureHeaderSize u32,
SignatureSize u32, SignatureHeader[SignatureHeaderSize]`, then entries, each
`SignatureOwner GUID[16] + SignatureData[SignatureSize - 16]`. A list's type says what its
entries are: an X.509 certificate (trusted or revoked signer) or a SHA-256 hash (one exact
program). Source: UEFI specification, "Signature Database".

Checks per list: size >= 28 + header size, `(size - 28 - header size) % SignatureSize == 0`,
`SignatureSize >= 16`, nothing past the buffer. GUIDs use the mixed-endian UEFI layout
(`uuid.UUID(bytes_le=...)`). A list that fails a check stops the walk with a problem, because
the next list's position depends on this one's size. Never raises on malformed input.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

# Only GUIDs verified against our fixtures and virt-firmware (docs/ARCHITECTURE.md). Other types
# are reported as "other" with their GUID until each is added from the UEFI specification with a test.
SIGNATURE_TYPES = {
    "a5c059a1-94e4-4aa7-87b5-ab155c2bf072": "x509",
    "c1c41626-504c-4092-aca9-41f936934328": "sha256",
}

LIST_HEADER = 28


@dataclass
class Entry:
    owner: str          # SignatureOwner GUID: who added it (Microsoft, shim, the machine's owner...)
    data: bytes
    offset: int         # byte offset of the entry within the database


@dataclass
class SignatureList:
    type_guid: str
    type_name: str      # "x509", "sha256" or "other"
    offset: int         # byte offset of the list within the database
    signature_size: int
    header: bytes
    entries: list[Entry]


@dataclass
class SignatureDatabase:
    lists: list[SignatureList] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def entries(self, type_name: str | None = None) -> list[Entry]:
        return [e for s in self.lists if type_name in (None, s.type_name) for e in s.entries]


def guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b))


def parse(data: bytes) -> SignatureDatabase:
    db = SignatureDatabase()
    off = 0
    while off < len(data):
        left = len(data) - off
        if left < LIST_HEADER:
            db.problems.append(f"{left} bytes at {off} are too short for a signature list header")
            break
        type_guid = guid(data[off:off + 16])
        size, hsize, ssize = struct.unpack_from("<III", data, off + 16)
        where = f"signature list at byte {off}"
        if size > left:
            db.problems.append(f"{where}: size {size} runs past the end ({left} bytes left)")
            break
        if size < LIST_HEADER + hsize:
            db.problems.append(f"{where}: size {size} is smaller than its headers ({LIST_HEADER} + {hsize})")
            break
        if ssize < 16:
            db.problems.append(f"{where}: signature size {ssize} is under 16 bytes")
            break
        body = size - LIST_HEADER - hsize
        if body % ssize:
            db.problems.append(f"{where}: {body} bytes of entries is not a multiple of {ssize}")
            break
        header = data[off + LIST_HEADER:off + LIST_HEADER + hsize]
        entries = []
        pos = off + LIST_HEADER + hsize
        for _ in range(body // ssize):
            entries.append(Entry(guid(data[pos:pos + 16]), data[pos + 16:pos + ssize], pos))
            pos += ssize
        db.lists.append(SignatureList(type_guid, SIGNATURE_TYPES.get(type_guid, "other"),
                                      off, ssize, header, entries))
        off += size
    return db
