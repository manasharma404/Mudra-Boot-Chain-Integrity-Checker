"""TCG PC Client firmware event log parser.

Source: TCG PC Client Platform Firmware Profile specification. The log is the firmware's diary of
everything it measured into the TPM at boot: one event per measurement, each saying which PCR
was extended, what kind of thing was measured, the digest(s) extended, and the measured data.

Format:
- The first event is always in the old SHA-1 format:
  `PCRIndex u32, EventType u32, Digest[20], EventSize u32, Event[EventSize]`.
- If that event is EV_NO_ACTION and its data starts with "Spec ID Event03\\0", the log is
  crypto-agile: the Spec ID event lists every hash algorithm in the log with its digest size, and
  every later event is `PCRIndex u32, EventType u32, Count u32,
  Count x (AlgorithmId u16, Digest[size from the Spec ID table]), EventSize u32, Event`.
- Otherwise the whole log is SHA-1 format.

Digest sizes come only from the Spec ID table, never from constants, so an algorithm we do not
know still parses. Every length and offset is bounds-checked; problems are collected as text and
the parser never raises on malformed input.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

from bcic.parsers import devicepath

EV_PREBOOT_CERT = 0x0
EV_POST_CODE = 0x1
EV_UNUSED = 0x2
EV_NO_ACTION = 0x3
EV_SEPARATOR = 0x4
EV_ACTION = 0x5
EV_EVENT_TAG = 0x6
EV_S_CRTM_CONTENTS = 0x7
EV_S_CRTM_VERSION = 0x8
EV_CPU_MICROCODE = 0x9
EV_PLATFORM_CONFIG_FLAGS = 0xA
EV_TABLE_OF_DEVICES = 0xB
EV_COMPACT_HASH = 0xC
EV_IPL = 0xD
EV_IPL_PARTITION_DATA = 0xE
EV_NONHOST_CODE = 0xF
EV_NONHOST_CONFIG = 0x10
EV_NONHOST_INFO = 0x11
EV_OMIT_BOOT_DEVICE_EVENTS = 0x12

EV_EFI_EVENT_BASE = 0x80000000
EV_EFI_VARIABLE_DRIVER_CONFIG = EV_EFI_EVENT_BASE + 0x1
EV_EFI_VARIABLE_BOOT = EV_EFI_EVENT_BASE + 0x2
EV_EFI_BOOT_SERVICES_APPLICATION = EV_EFI_EVENT_BASE + 0x3
EV_EFI_BOOT_SERVICES_DRIVER = EV_EFI_EVENT_BASE + 0x4
EV_EFI_RUNTIME_SERVICES_DRIVER = EV_EFI_EVENT_BASE + 0x5
EV_EFI_GPT_EVENT = EV_EFI_EVENT_BASE + 0x6
EV_EFI_ACTION = EV_EFI_EVENT_BASE + 0x7
EV_EFI_PLATFORM_FIRMWARE_BLOB = EV_EFI_EVENT_BASE + 0x8
EV_EFI_HANDOFF_TABLES = EV_EFI_EVENT_BASE + 0x9
EV_EFI_PLATFORM_FIRMWARE_BLOB2 = EV_EFI_EVENT_BASE + 0xA
EV_EFI_HANDOFF_TABLES2 = EV_EFI_EVENT_BASE + 0xB
EV_EFI_VARIABLE_BOOT2 = EV_EFI_EVENT_BASE + 0xC
EV_EFI_HCRTM_EVENT = EV_EFI_EVENT_BASE + 0x10
EV_EFI_VARIABLE_AUTHORITY = EV_EFI_EVENT_BASE + 0xE0

EVENT_TYPE_NAMES: dict[int, str] = {
    value: name for name, value in globals().items()
    if name.startswith("EV_") and name != "EV_EFI_EVENT_BASE" and isinstance(value, int)
}

# TPM 2.0 algorithm ids (TCG Algorithm Registry) to the names tpm2_eventlog and sysfs use.
ALGORITHM_NAMES: dict[int, str] = {
    0x0004: "sha1",
    0x000B: "sha256",
    0x000C: "sha384",
    0x000D: "sha512",
    0x0012: "sm3_256",
}

SPEC_ID_SIGNATURE = b"Spec ID Event03\0"
STARTUP_LOCALITY_SIGNATURE = b"StartupLocality\0"
SHA1_HEADER = 32        # PCRIndex, EventType, Digest[20], EventSize
AGILE_HEADER = 12       # PCRIndex, EventType, Count (digests and EventSize follow)
MAX_DIGESTS = 32        # no real log has more; a bigger count means corruption

VARIABLE_EVENTS = {EV_EFI_VARIABLE_DRIVER_CONFIG, EV_EFI_VARIABLE_BOOT,
                   EV_EFI_VARIABLE_BOOT2, EV_EFI_VARIABLE_AUTHORITY}
IMAGE_EVENTS = {EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_BOOT_SERVICES_DRIVER,
                EV_EFI_RUNTIME_SERVICES_DRIVER}
TEXT_EVENTS = {EV_ACTION, EV_EFI_ACTION, EV_IPL}


def type_name(event_type: int) -> str:
    return EVENT_TYPE_NAMES.get(event_type, f"EV_UNKNOWN_0x{event_type:08x}")


def algorithm_name(alg_id: int) -> str:
    return ALGORITHM_NAMES.get(alg_id, f"alg_0x{alg_id:04x}")


@dataclass(frozen=True)
class Algorithm:
    id: int
    name: str
    size: int


@dataclass
class Event:
    index: int                      # position in the log, 0 = the first (header) event
    offset: int                     # byte offset of the event in the log
    pcr: int
    type: int
    digests: dict[str, bytes]       # algorithm name -> digest, in log order
    data: bytes
    decoded: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)   # oddities in this event's data

    @property
    def type_name(self) -> str:
        return type_name(self.type)


@dataclass
class EventLog:
    format: str                     # "crypto-agile", "sha1" or "empty"
    algorithms: list[Algorithm]
    events: list[Event]
    problems: list[str]             # the log's structure: what could not be parsed

    @property
    def notes(self) -> list[str]:
        """Every event's data oddities, as 'event N at byte B: note'."""
        return [f"event {e.index} at byte {e.offset}: {n}" for e in self.events for n in e.notes]


# --- event data decoders ---------------------------------------------------------------------

def decode_variable(data: bytes) -> tuple[dict, list[str]]:
    """UEFI_VARIABLE_DATA: GUID[16], UnicodeNameLength u64 (chars), VariableDataLength u64,
    UnicodeName (UTF-16LE), VariableData."""
    if len(data) < 32:
        return {}, [f"variable event data is {len(data)} bytes, needs at least 32"]
    guid = str(uuid.UUID(bytes_le=data[:16]))
    name_chars, data_len = struct.unpack_from("<QQ", data, 16)
    name_end = 32 + 2 * name_chars
    if name_chars > len(data) or name_end > len(data):
        return {"variable_guid": guid}, [f"variable name length {name_chars} runs past the event"]
    name = data[32:name_end].decode("utf-16-le", errors="replace")
    if data_len > len(data) - name_end:
        return ({"variable_guid": guid, "variable_name": name},
                [f"variable {name}: data length {data_len} runs past the event"])
    value = data[name_end:name_end + data_len]
    out = {"variable_guid": guid, "variable_name": name, "variable_data": value}
    problems = []
    if name_end + data_len != len(data):
        problems.append(f"variable {name}: {len(data) - name_end - data_len} extra bytes after data")
    return out, problems


def decode_image(data: bytes) -> tuple[dict, list[str]]:
    """UEFI_IMAGE_LOAD_EVENT: ImageLocationInMemory u64, ImageLengthInMemory u64,
    ImageLinkTimeAddress u64, LengthOfDevicePath u64, DevicePath."""
    if len(data) < 32:
        return {}, [f"image event data is {len(data)} bytes, needs at least 32"]
    location, length, link, dp_len = struct.unpack_from("<QQQQ", data, 0)
    out: dict = {"image_location": location, "image_length": length, "image_link_address": link}
    if dp_len > len(data) - 32:
        return out, [f"device path length {dp_len} runs past the event"]
    dp = devicepath.parse(data[32:32 + dp_len])
    out["device_path"] = dp.text()
    out["file_path"] = dp.file_path
    if dp.firmware_volume:
        out["firmware_volume"] = True
    if dp.partition:
        out["partition"] = dp.partition
    return out, dp.problems


def decode(event_type: int, data: bytes) -> tuple[dict, list[str]]:
    if event_type in VARIABLE_EVENTS:
        return decode_variable(data)
    if event_type in IMAGE_EVENTS:
        return decode_image(data)
    if event_type == EV_SEPARATOR:
        if len(data) == 4:
            return {"separator": struct.unpack("<I", data)[0]}, []
        return {}, [f"separator data is {len(data)} bytes, expected 4"]
    if event_type in TEXT_EVENTS:
        return {"text": data.decode("utf-8", errors="replace")}, []
    if event_type == EV_NO_ACTION and data.startswith(STARTUP_LOCALITY_SIGNATURE):
        if len(data) >= len(STARTUP_LOCALITY_SIGNATURE) + 1:
            return {"startup_locality": data[len(STARTUP_LOCALITY_SIGNATURE)]}, []
        return {}, ["StartupLocality event has no locality byte"]
    return {}, []


# --- the log ---------------------------------------------------------------------------------

def _parse_spec_id(data: bytes) -> tuple[list[Algorithm], list[str]]:
    """TCG_EfiSpecIDEvent: Signature[16], platformClass u32, specVersionMinor u8,
    specVersionMajor u8, specErrata u8, uintnSize u8, numberOfAlgorithms u32,
    numberOfAlgorithms x (algorithmId u16, digestSize u16), vendorInfoSize u8, vendorInfo."""
    if len(data) < 28:
        return [], ["Spec ID event too short"]
    count = struct.unpack_from("<I", data, 24)[0]
    if count == 0 or 28 + 4 * count > len(data):
        return [], [f"Spec ID event lists {count} algorithms, which do not fit in its data"]
    algs: list[Algorithm] = []
    for i in range(count):
        alg_id, size = struct.unpack_from("<HH", data, 28 + 4 * i)
        if size == 0:
            return [], [f"Spec ID event gives algorithm 0x{alg_id:04x} a digest size of 0"]
        algs.append(Algorithm(alg_id, algorithm_name(alg_id), size))
    return algs, []


def _only_padding(data: bytes, off: int = 0) -> bool:
    """True if everything from `off` on is one padding byte (0x00 or 0xFF), as some
    firmware and kernels leave after the last event."""
    if off >= len(data):
        return True
    pad = data[off]
    if pad not in (0x00, 0xFF):
        return False
    return data.count(pad, off) == len(data) - off


def _add_event(log: EventLog, offset: int, pcr: int, etype: int,
               digests: dict[str, bytes], data: bytes) -> None:
    decoded, notes = decode(etype, data)
    log.events.append(Event(len(log.events), offset, pcr, etype, digests, data, decoded, notes))


def parse(data: bytes) -> EventLog:
    log = EventLog(format="empty", algorithms=[], events=[], problems=[])
    if len(data) < SHA1_HEADER or _only_padding(data, 0):
        log.problems.append(f"event log is {len(data)} bytes: no events")
        return log

    # First event: always SHA-1 format.
    pcr, etype = struct.unpack_from("<II", data, 0)
    digest = data[8:28]
    size = struct.unpack_from("<I", data, 28)[0]
    if size > len(data) - SHA1_HEADER:
        log.problems.append(f"first event's size {size} runs past the end of the log")
        return log
    first = data[SHA1_HEADER:SHA1_HEADER + size]
    if etype == EV_NO_ACTION and first.startswith(SPEC_ID_SIGNATURE):
        algs, problems = _parse_spec_id(first)
        if problems:
            log.problems.extend(problems)
            return log
        log.format, log.algorithms = "crypto-agile", algs
    else:
        log.format = "sha1"
        log.algorithms = [Algorithm(0x0004, "sha1", 20)]
    _add_event(log, 0, pcr, etype, {"sha1": digest}, first)
    off = SHA1_HEADER + size

    if log.format == "sha1":
        _parse_sha1_events(data, off, log)
    else:
        _parse_agile_events(data, off, log)
    return log


def _stop(log: EventLog, data: bytes, off: int, reason: str) -> None:
    if not _only_padding(data, off):
        log.problems.append(f"{len(data) - off} trailing bytes at byte {off} not parsed: {reason}")


def _parse_sha1_events(data: bytes, off: int, log: EventLog) -> None:
    while off < len(data):
        if len(data) - off < SHA1_HEADER:
            return _stop(log, data, off, "too short for an event header")
        pcr, etype = struct.unpack_from("<II", data, off)
        digest = data[off + 8:off + 28]
        size = struct.unpack_from("<I", data, off + 28)[0]
        if size > len(data) - off - SHA1_HEADER:
            return _stop(log, data, off, f"event size {size} runs past the end")
        if _only_padding(data, off):
            return
        _add_event(log, off, pcr, etype, {"sha1": digest},
                   data[off + SHA1_HEADER:off + SHA1_HEADER + size])
        off += SHA1_HEADER + size


def _parse_agile_events(data: bytes, off: int, log: EventLog) -> None:
    sizes = {a.id: a for a in log.algorithms}
    while off < len(data):
        if _only_padding(data, off):
            return
        if len(data) - off < AGILE_HEADER:
            return _stop(log, data, off, "too short for an event header")
        pcr, etype, count = struct.unpack_from("<III", data, off)
        if count > MAX_DIGESTS:
            return _stop(log, data, off, f"digest count {count} is not plausible")
        pos = off + AGILE_HEADER
        digests: dict[str, bytes] = {}
        for _ in range(count):
            if len(data) - pos < 2:
                return _stop(log, data, off, "digest list runs past the end")
            alg_id = struct.unpack_from("<H", data, pos)[0]
            alg = sizes.get(alg_id)
            if alg is None:
                return _stop(log, data, off,
                             f"algorithm 0x{alg_id:04x} is not in the Spec ID table, so its digest size is unknown")
            if len(data) - pos - 2 < alg.size:
                return _stop(log, data, off, "digest runs past the end")
            digests[alg.name] = data[pos + 2:pos + 2 + alg.size]
            pos += 2 + alg.size
        if len(data) - pos < 4:
            return _stop(log, data, off, "event size runs past the end")
        size = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if size > len(data) - pos:
            return _stop(log, data, off, f"event size {size} runs past the end")
        _add_event(log, off, pcr, etype, digests, data[pos:pos + size])
        off = pos + size
