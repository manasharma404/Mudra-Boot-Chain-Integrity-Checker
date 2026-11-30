"""UEFI device paths: the firmware's description of where a boot program was loaded from.

A device path is a chain of nodes, each `Type u8, SubType u8, Length u16 (whole node, >= 4)`,
ending with the end node 0x7F/0xFF (0x7F/0x01 ends one instance and starts the next).
Source: UEFI specification, "Device Path Protocol". We decode Hard Drive (4/1) and File Path
(4/4); every other node is kept as raw bytes. Never raises on malformed input.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

MEDIA = 0x04
HARD_DRIVE = 0x01
FILE_PATH = 0x04
PIWG_FIRMWARE_FILE = 0x06
PIWG_FIRMWARE_VOLUME = 0x07
END = 0x7F
END_ENTIRE = 0xFF
END_INSTANCE = 0x01


@dataclass
class Node:
    type: int
    subtype: int
    data: bytes
    text: str


@dataclass
class DevicePath:
    nodes: list[Node] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def file_path(self) -> str | None:
        """The File Path node's text (the last one, if several), or None."""
        paths = [n.text for n in self.nodes if (n.type, n.subtype) == (MEDIA, FILE_PATH)]
        return paths[-1] if paths else None

    @property
    def partition(self) -> dict | None:
        """The Hard Drive node's fields, or None."""
        for n in self.nodes:
            if (n.type, n.subtype) == (MEDIA, HARD_DRIVE) and len(n.data) >= 38:
                return _hard_drive_fields(n.data)
        return None

    @property
    def firmware_volume(self) -> bool:
        """Loaded from the firmware's own flash (a PIWG firmware volume 4/7 or firmware file 4/6 node).
        EDK2 runs such images without checking db or dbx (DxeImageVerificationLib: IMAGE_FROM_FV is
        ALWAYS_EXECUTE)."""
        return any(n.type == MEDIA and n.subtype in (PIWG_FIRMWARE_FILE, PIWG_FIRMWARE_VOLUME) for n in self.nodes)

    def text(self) -> str:
        return "/".join(n.text for n in self.nodes)


def _hard_drive_fields(d: bytes) -> dict:
    number, start, size = struct.unpack_from("<IQQ", d, 0)
    signature, mbr_type, sig_type = d[20:36], d[36], d[37]
    if sig_type == 2:
        sig = str(uuid.UUID(bytes_le=signature))
        kind = "GPT"
    elif sig_type == 1:
        sig = f"0x{int.from_bytes(signature[:4], 'little'):08x}"
        kind = "MBR"
    else:
        sig = signature.hex()
        kind = f"type{sig_type}"
    return {"number": number, "start": start, "size": size, "kind": kind,
            "signature": sig, "mbr_type": mbr_type}


def _utf16z(data: bytes) -> str:
    if len(data) % 2:
        data = data[:-1]
    text = data.decode("utf-16-le", errors="replace")
    end = text.find("\0")
    return text if end < 0 else text[:end]


def parse(data: bytes) -> DevicePath:
    dp = DevicePath()
    off = 0
    while off < len(data):
        if len(data) - off < 4:
            dp.problems.append(f"device path: {len(data) - off} trailing bytes at {off}")
            break
        ntype, nsub, length = struct.unpack_from("<BBH", data, off)
        if length < 4 or off + length > len(data):
            dp.problems.append(f"device path: node at {off} has bad length {length}")
            break
        body = data[off + 4:off + length]
        off += length
        if ntype == END and nsub == END_ENTIRE:
            break
        if ntype == END and nsub == END_INSTANCE:
            dp.nodes.append(Node(ntype, nsub, body, ","))
            continue
        if (ntype, nsub) == (MEDIA, HARD_DRIVE):
            if len(body) >= 38:
                f = _hard_drive_fields(body)
                text = f"HD({f['number']},{f['kind']},{f['signature']},0x{f['start']:x},0x{f['size']:x})"
            else:
                dp.problems.append(f"device path: Hard Drive node too short ({len(body)} bytes)")
                text = f"HD(?{body.hex()})"
        elif (ntype, nsub) == (MEDIA, FILE_PATH):
            text = _utf16z(body)
        else:
            text = f"Path({ntype},{nsub},{body.hex()})"
        dp.nodes.append(Node(ntype, nsub, body, text))
    return dp
