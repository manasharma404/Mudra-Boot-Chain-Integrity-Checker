"""Replay the firmware event log into PCR values and compare them with the TPM's.

A PCR (Platform Configuration Register) can only be extended, never set:
`new = H(old || digest)`. Replaying every logged digest, in order, from the PCR's start value
must therefore give exactly the value the TPM reports; if it does not, the log is not a true
record of this boot (witness W3).

Rules (docs/ARCHITECTURE.md, "Replay"):
- One replay per bank (hash algorithm) the log carries.
- PCRs start at zero, except PCR 0, whose last byte is the locality from a StartupLocality
  EV_NO_ACTION event, if there is one.
- EV_NO_ACTION events are never extended.
- PCRs 0-7 must match. PCRs 8-15 can be extended later by software outside the firmware log
  (systemd in PCR 11, systemd-cryptsetup in 15, IMA in 10): systemd's measure log
  (CEL-JSON, eventlog/tpm2-measure.log) is replayed on top when present; without it a difference
  there is "extended-after-boot", not a mismatch. PCRs 16-23 are not boot PCRs: not checked.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from bcic.parsers.eventlog import EV_NO_ACTION, EventLog

# Names as the event-log parser and the kernel's sysfs PCR banks use them -> hashlib names.
HASHLIB_NAMES = {"sha1": "sha1", "sha256": "sha256", "sha384": "sha384",
                 "sha512": "sha512", "sm3_256": "sm3"}

FIRMWARE_PCRS = range(0, 8)
SOFTWARE_PCRS = range(8, 16)


@dataclass
class Replay:
    pcrs: dict[str, dict[int, bytes]]      # bank -> PCR index -> replayed value (touched PCRs only)
    sizes: dict[str, int]                  # bank -> digest size
    locality: int
    problems: list[str] = field(default_factory=list)

    def start_value(self, bank: str, pcr: int) -> bytes:
        size = self.sizes[bank]
        if pcr == 0:
            return bytes(size - 1) + bytes([self.locality & 0xFF])
        return bytes(size)


def _hasher(bank: str):
    name = HASHLIB_NAMES.get(bank)
    if name is None:
        return None
    try:
        hashlib.new(name)
    except ValueError:
        return None
    return lambda b: hashlib.new(name, b).digest()


def replay(log: EventLog) -> Replay:
    locality = 0
    for e in log.events:
        if e.type == EV_NO_ACTION and "startup_locality" in e.decoded:
            locality = e.decoded["startup_locality"]
            break

    result = Replay(pcrs={}, sizes={}, locality=locality)
    for alg in log.algorithms:
        h = _hasher(alg.name)
        if h is None:
            result.problems.append(f"bank {alg.name}: no hash implementation, not replayed")
            continue
        result.sizes[alg.name] = alg.size
        values: dict[int, bytes] = {}
        for e in log.events:
            if e.type == EV_NO_ACTION:
                continue
            digest = e.digests.get(alg.name)
            if digest is None:
                result.problems.append(f"bank {alg.name}: event {e.index} has no digest, replay incomplete")
                continue
            current = values.get(e.pcr)
            if current is None:
                current = result.start_value(alg.name, e.pcr)
            values[e.pcr] = h(current + digest)
        result.pcrs[alg.name] = values
    return result


# --- systemd's measure log (CEL-JSON in JSON-SEQ: each record is RS + JSON + newline) ---------

@dataclass
class MeasureLog:
    records: list[tuple[int, dict[str, bytes]]]    # (pcr, bank -> digest)
    problems: list[str] = field(default_factory=list)


def parse_measure_log(data: bytes) -> MeasureLog:
    out = MeasureLog(records=[])
    chunks = [c for c in data.split(b"\x1e") if c.strip()]
    for n, chunk in enumerate(chunks):
        try:
            rec = json.loads(chunk.decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("record is not an object")
            pcr = rec["pcr"]
            if not isinstance(pcr, int) or not 0 <= pcr <= 23:
                raise ValueError(f"bad pcr {pcr!r}")
            digests = {d["hashAlg"]: bytes.fromhex(d["digest"]) for d in rec["digests"]}
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            out.problems.append(f"measure log record {n}: {exc}")
            continue
        out.records.append((pcr, digests))
    return out


# --- comparison with the TPM -----------------------------------------------------------------

@dataclass
class PcrResult:
    bank: str
    pcr: int
    actual: bytes
    expected: bytes | None
    status: str   # match | mismatch | extended-after-boot | not-checked | bank-not-in-log


def compare(result: Replay, actual: dict[str, dict[int, bytes]],
            measure: MeasureLog | None = None) -> list[PcrResult]:
    """Compare replayed values with the TPM's (`actual`: bank -> PCR -> value)."""
    rows: list[PcrResult] = []
    for bank in sorted(actual):
        if bank not in result.pcrs:
            rows += [PcrResult(bank, p, v, None, "bank-not-in-log") for p, v in sorted(actual[bank].items())]
            continue
        expected = dict(result.pcrs[bank])
        if measure is not None:
            h = _hasher(bank)
            for pcr, digests in measure.records:
                if bank in digests and h is not None:
                    current = expected.get(pcr, result.start_value(bank, pcr))
                    expected[pcr] = h(current + digests[bank])
        for pcr, value in sorted(actual[bank].items()):
            if pcr not in FIRMWARE_PCRS and pcr not in SOFTWARE_PCRS:
                rows.append(PcrResult(bank, pcr, value, None, "not-checked"))
                continue
            want = expected.get(pcr, result.start_value(bank, pcr))
            if value == want:
                status = "match"
            elif pcr in SOFTWARE_PCRS and measure is None:
                status = "extended-after-boot"
            else:
                status = "mismatch"
            rows.append(PcrResult(bank, pcr, value, want, status))
    return rows
