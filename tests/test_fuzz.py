"""B4: property-based fuzzing (Hypothesis). For random and mutated inputs, every parser returns
(never raises) and finishes quickly (the deadline catches loops). Hostile firmware data, a
tampered capture or a corrupted file must become a problem in the report, not a crash."""

from __future__ import annotations

from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bcic import certs
from bcic.parsers import efivar, esl, eventlog, pe, sbat
from bcic.replay import parse_measure_log, replay

ROOT = Path(__file__).resolve().parent.parent
SEEDS = {
    "eventlog": [p.read_bytes() for p in sorted((ROOT / "fixtures" / "eventlog").glob("*.bin"))],
    "esl": [p.read_bytes() for p in sorted((ROOT / "fixtures" / "esl").iterdir())],
    "cert": [p.read_bytes() for p in sorted((ROOT / "knowledge" / "certs").glob("*.der"))],
}
STUB = Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
if STUB.exists():
    SEEDS["pe"] = [STUB.read_bytes()[:65536]]
FAST = settings(max_examples=300, deadline=2000, suppress_health_check=[HealthCheck.too_slow])


@st.composite
def mutated(draw, kind: str):
    """A fixture with a few bytes overwritten, a slice cut out, or truncated."""
    data = bytearray(draw(st.sampled_from(SEEDS.get(kind) or [b"MZ" + bytes(256)])))
    for _ in range(draw(st.integers(1, 8))):
        if data:
            data[draw(st.integers(0, len(data) - 1))] = draw(st.integers(0, 255))
    if draw(st.booleans()) and len(data) > 2:
        a = draw(st.integers(0, len(data) - 1))
        b = draw(st.integers(a, min(len(data), a + 64)))
        del data[a:b]
    return bytes(data[:draw(st.integers(0, len(data)))])


blobs = st.binary(max_size=4096)


@FAST
@given(st.one_of(blobs, mutated("eventlog")))
def test_eventlog_and_replay(data: bytes) -> None:
    log = eventlog.parse(data)
    replay(log)
    assert all(0 <= e.offset < max(len(data), 1) for e in log.events)


@FAST
@given(st.one_of(blobs, mutated("esl")))
def test_efivar_and_esl(data: bytes) -> None:
    var = efivar.parse(data, "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
    for blob in (data, var.data):
        db = esl.parse(blob)
        assert sum(len(s.entries) for s in db.lists) == len(db.entries())


@FAST
@given(st.one_of(blobs, mutated("cert")))
def test_certificates(data: bytes) -> None:
    info = certs.parse_cert(data)
    assert len(info.sha256) == 64


@FAST
@given(st.one_of(blobs, mutated("pe")))
def test_pe(data: bytes) -> None:
    img = pe.parse(data)
    h = img.authenticode(data)
    assert h is None or len(h) == 32
    for start, end in img.ranges:
        assert 0 <= start <= end <= len(data)


@FAST
@given(st.one_of(blobs, st.text(max_size=512).map(lambda s: s.encode())))
def test_sbat_and_measure_log(data: bytes) -> None:
    s = sbat.parse(data)
    assert all(isinstance(v, int) for v in s.entries.values())
    parse_measure_log(data)


def test_sbat_examples() -> None:
    s = sbat.parse(b"sbat,1,2024010900\nshim,4\ngrub,3\ngrub.debian,4\n")
    assert s.version == "2024010900" and s.entries == {"sbat": 1, "shim": 4, "grub": 3, "grub.debian": 4}
    assert sbat.parse(b"shim,x\n,3\n").problems and sbat.parse(b"").entries == {}
