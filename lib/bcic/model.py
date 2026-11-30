"""Everything the checks need from one bundle, parsed once. Built from the bundle alone."""

from __future__ import annotations

from dataclasses import dataclass, field

from bcic import bundle as bundle_mod
from bcic import certs
from bcic.parsers import efivar, esl
from bcic.parsers.eventlog import EventLog, parse
from bcic.replay import PcrResult, Replay, compare, parse_measure_log, replay

STORES = ("PK", "KEK", "db", "dbx", "PKDefault", "KEKDefault", "dbDefault", "dbxDefault",
          "MokListRT")


@dataclass
class Store:
    name: str
    var: efivar.EfiVar
    db: esl.SignatureDatabase
    certs: list[tuple[esl.Entry, certs.CertInfo]]


@dataclass
class Model:
    bundle: bundle_mod.Bundle
    knowledge: certs.Knowledge
    log: EventLog | None = None
    replay: Replay | None = None
    pcr_rows: list[PcrResult] = field(default_factory=list)
    actual_pcrs: dict[str, dict[int, bytes]] = field(default_factory=dict)
    vars: dict[str, efivar.EfiVar] = field(default_factory=dict)
    stores: dict[str, Store] = field(default_factory=dict)
    dmi: dict[str, str] = field(default_factory=dict)
    os_release: dict[str, str] = field(default_factory=dict)


def _kv(raw: bytes | None, sep: str = "=") -> dict[str, str]:
    out = {}
    for line in (raw or b"").decode("utf-8", "replace").splitlines():
        if sep in line:
            k, _, v = line.partition(sep)
            out[k.strip()] = v.strip().strip('"')
    return out


def build(b: bundle_mod.Bundle, knowledge: certs.Knowledge) -> Model:
    m = Model(bundle=b, knowledge=knowledge)
    data = b.read("eventlog/binary_bios_measurements")
    if data is not None:
        m.log = parse(data)
        m.replay = replay(m.log)
    m.actual_pcrs = b.pcrs()
    if m.replay and m.actual_pcrs:
        raw = b.read("eventlog/tpm2-measure.log")
        m.pcr_rows = compare(m.replay, m.actual_pcrs, parse_measure_log(raw) if raw else None)
    m.vars = b.efivars()
    for name in STORES:
        var = m.vars.get(name)
        if var is None:
            continue
        db = esl.parse(var.data)
        m.stores[name] = Store(name, var, db, [(e, certs.identify(certs.parse_cert(e.data), knowledge))
                                               for e in db.entries("x509")])
    m.dmi = _kv(b.read("system/dmi.txt"))
    m.os_release = _kv(b.read("system/os-release"))
    return m
