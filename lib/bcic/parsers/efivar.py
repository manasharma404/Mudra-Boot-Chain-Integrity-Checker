"""efivarfs files: one UEFI variable each, named `<Name>-<VendorGUID>`.

Linux shows every firmware variable as a file under /sys/firmware/efi/efivars/. Each file starts
with a 4-byte little-endian attribute word (which says who may read and write the variable),
followed by the variable's data. Source: Linux kernel Documentation/filesystems/efivarfs.rst and
the UEFI specification's GetVariable(). Never raises on malformed input.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

# UEFI specification, "Variable Services": EFI_VARIABLE_* attribute bits.
ATTRIBUTES = [
    (0x01, "NON_VOLATILE"),
    (0x02, "BOOTSERVICE_ACCESS"),
    (0x04, "RUNTIME_ACCESS"),
    (0x08, "HARDWARE_ERROR_RECORD"),
    (0x10, "AUTHENTICATED_WRITE_ACCESS"),
    (0x20, "TIME_BASED_AUTHENTICATED_WRITE_ACCESS"),
    (0x40, "APPEND_WRITE"),
    (0x80, "ENHANCED_AUTHENTICATED_ACCESS"),
]

GLOBAL_VARIABLE = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
IMAGE_SECURITY_DATABASE = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SHIM_LOCK = "605dab50-e046-4300-abb6-3dd810dd8b23"
SYSTEMD_BOOT = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"

_FILENAME = re.compile(r"^(?P<name>.+)-(?P<guid>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                       r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")


@dataclass
class EfiVar:
    attributes: int
    data: bytes
    name: str | None = None
    guid: str | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def attribute_names(self) -> list[str]:
        names = [n for bit, n in ATTRIBUTES if self.attributes & bit]
        unknown = self.attributes & ~sum(bit for bit, _ in ATTRIBUTES)
        if unknown:
            names.append(f"0x{unknown:x}")
        return names

    def as_bool(self) -> bool | None:
        """One-byte flags such as SecureBoot and SetupMode: 1 = on, 0 = off, else unknown."""
        if len(self.data) != 1 or self.data[0] not in (0, 1):
            return None
        return self.data[0] == 1

    def as_u16_list(self) -> list[int]:
        """BootOrder: a list of little-endian u16 boot-option numbers."""
        n = len(self.data) // 2
        return list(struct.unpack_from(f"<{n}H", self.data)) if n else []


def split_filename(filename: str) -> tuple[str, str] | None:
    """`db-d719b2cb-...` -> ("db", "d719b2cb-..."), or None if it is not a variable file name."""
    m = _FILENAME.match(filename)
    return (m.group("name"), m.group("guid").lower()) if m else None


def parse(data: bytes, filename: str | None = None) -> EfiVar:
    split = split_filename(filename) if filename else None
    name, guid = split if split else (None, None)
    if len(data) < 4:
        return EfiVar(0, b"", name, guid, [f"variable file is {len(data)} bytes, shorter than its 4-byte header"])
    return EfiVar(struct.unpack_from("<I", data, 0)[0], data[4:], name, guid)
