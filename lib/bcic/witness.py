"""Witnesses: each security fact read from two or more independent sources (docs/ARCHITECTURE.md).

Sources are either "now" (a firmware variable read at capture time) or "boot" (what the firmware
measured into the TPM-anchored event log, or what the kernel logged, while starting). Agreement is
evidence; disagreement is the finding. W4 (boot files on disk) comes with the PE parser in B4.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from bcic.checks.rollover import trusted_ids
from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model
from bcic.parsers import pe
from bcic.parsers.eventlog import EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL

CAT = "witness"
POLICY = ("PK", "KEK", "db", "dbx")
KERNEL_SB = re.compile(r"^(?:\[[^\]]*\]\s*)?(?:secureboot:\s*)?secure boot (enabled|disabled)\s*$", re.I)


@dataclass
class Witness:
    id: str
    fact: str
    agree: bool | None
    sources: list[dict] = field(default_factory=list)
    finding: str | None = None

    def to_dict(self) -> dict:
        d = {"id": self.id, "fact": self.fact, "agree": self.agree, "sources": self.sources}
        if self.finding:
            d["finding"] = self.finding
        return d


def _src(name: str, value: str, when: str) -> dict:
    return {"name": name, "value": value, "when": when}


def _measured_policy(m: Model) -> dict[str, list]:
    """Variable name -> PCR 7 EV_EFI_VARIABLE_DRIVER_CONFIG events for it, in log order."""
    out: dict[str, list] = {}
    for e in m.log.events if m.log else []:
        if e.pcr == 7 and e.type == EV_EFI_VARIABLE_DRIVER_CONFIG and "variable_name" in e.decoded:
            out.setdefault(e.decoded["variable_name"], []).append(e)
    return out


def evaluate(m: Model, texts: Texts, found: list[Finding]) -> tuple[list[Witness], list[Finding]]:
    if m.bundle.manifest.get("efi") is False:
        return [], []
    witnesses: list[Witness] = []
    findings: list[Finding] = []
    for fn in (_w1, _w2, _w3, _w4, _w5, _w6, _w8):
        w, fs = fn(m, texts, found)
        if w:
            witnesses.append(w)
        findings += fs
    return witnesses, findings


# --- W1: Secure Boot was on at boot ---------------------------------------------------------------

def _w1(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    srcs, values = [], []
    var = m.vars.get("SecureBoot")
    if var is not None and var.as_bool() is not None:
        v = "on" if var.as_bool() else "off"
        srcs.append(_src("SecureBoot variable", v, "now"))
        values.append(v)
    measured = _measured_policy(m).get("SecureBoot")
    if measured:
        d = measured[-1].decoded.get("variable_data", b"")
        v = "on" if d == b"\x01" else "off"
        srcs.append(_src("PCR 7 measurement", v, "boot"))
        values.append(v)
    raw = (m.bundle.read("system/kernel-sb.txt") or b"").decode("utf-8", "replace")
    kernel = [mm.group(1).lower() for line in raw.splitlines() if (mm := KERNEL_SB.match(line.strip()))]
    if kernel:
        v = "on" if kernel[-1] == "enabled" else "off"
        srcs.append(_src("Linux kernel log", v, "boot"))
        values.append(v)
    if len(values) < 2:
        return (Witness("W1", "Secure Boot was on at start-up", None, srcs, None), [])
    facts = "; ".join(f"{s['name']} ({s['when']}): {s['value']}" for s in srcs)
    ev = [Evidence(s["name"], s["value"], s["when"]) for s in srcs]
    if len(set(values)) > 1:
        f = make("W1.SECUREBOOT", "red", CAT, texts, f"Sources disagree: {facts}.", variant="disagree",
                 evidence=ev, witnesses=["W1"])
        return Witness("W1", "Secure Boot was on at start-up", False, srcs, f.id), [f]
    if values[0] == "off":
        f = make("W1.SECUREBOOT", "info", CAT, texts, f"Sources agree Secure Boot was off: {facts}.",
                 variant="off", evidence=ev, witnesses=["W1"])
    else:
        f = make("W1.SECUREBOOT", "green", CAT, texts, f"All {len(values)} sources agree: {facts}.",
                 variant=None if len(values) == 3 else "partial", evidence=ev, witnesses=["W1"])
    return Witness("W1", "Secure Boot was on at start-up", True, srcs, f.id), [f]


# --- W2: PK, KEK, db and dbx are what booted --------------------------------------------------------

def _w2(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    measured = _measured_policy(m)
    names = [n for n in POLICY if n in measured]
    if not names:
        return None, []
    changed, now_all, then_all, quirks = [], b"", b"", []
    for n in names:
        e = measured[n][-1]
        then = e.decoded.get("variable_data", b"")
        now = m.vars[n].data if n in m.vars else b""   # an absent variable is measured as empty
        now_all, then_all = now_all + now, then_all + then
        if now != then:
            changed.append(f"{n} ({len(then)} bytes at boot, {len(now)} now)")
        for bank, digest in e.digests.items():
            h = _hash(bank)
            if h and digest != h(e.data) and digest == h(then):
                quirks.append(f"{n} ({bank}): digest covers VariableData only, not UEFI_VARIABLE_DATA")
    srcs = [_src("PK, KEK, db, dbx files", f"sha256 {hashlib.sha256(now_all).hexdigest()[:16]}", "now"),
            _src("PCR 7 measured contents", f"sha256 {hashlib.sha256(then_all).hexdigest()[:16]}", "boot")]
    ev = [Evidence(n, f"{len(m.vars[n].data) if n in m.vars else 0} bytes now", "efivars") for n in names]
    out: list[Finding] = []
    if changed:
        f = make("W2.POLICY", "amber", CAT, texts, f"Changed since boot: {', '.join(changed)}. "
                 "The next boot's PCR 7 will differ.", variant="changed", evidence=ev, witnesses=["W2"])
    else:
        f = make("W2.POLICY", "green", CAT, texts,
                 f"{', '.join(names)} equal, byte for byte, what PCR 7 measured at boot.",
                 evidence=ev, witnesses=["W2"])
    out.append(f)
    if quirks:
        out.append(make("MB.QUIRK", "info", "measured", texts, "Firmware quirk: " + "; ".join(quirks) + ".",
                        evidence=[Evidence("quirk", q, "eventlog") for q in quirks]))
    return Witness("W2", "Secure Boot keys are what the computer started with", not changed, srcs, f.id), out


def _hash(bank: str):
    try:
        hashlib.new({"sm3_256": "sm3"}.get(bank, bank))
    except (ValueError, TypeError):
        return None
    name = {"sm3_256": "sm3"}.get(bank, bank)
    return lambda b: hashlib.new(name, b).digest()


# --- W3: the event log is genuine -------------------------------------------------------------------

def _w3(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    low = [r for r in m.pcr_rows if r.pcr < 8]
    if not low:
        return None, []
    ok = sum(r.status == "match" for r in low)
    srcs = [_src("Event log replay", f"PCRs 0-7 recomputed in {', '.join(sorted({r.bank for r in low}))}", "boot"),
            _src("TPM PCR values", f"{ok} of {len(low)} equal the replay", "now")]
    return Witness("W3", "The boot record is complete and unaltered", ok == len(low), srcs, "MB.REPLAY"), []


# --- W4: the boot programs on disk are the ones that ran ----------------------------------------------

def esp_hashes(m: Model, banks: list[str]) -> dict[str, dict[str, bytes]]:
    """ESP path (as in the bundle, without esp/files/) -> bank -> Authenticode hash."""
    out = {}
    for rel in m.bundle.list("esp/files/"):
        data = m.bundle.read(rel)
        img = pe.parse(data)
        if img.ranges:
            out[rel[len("esp/files/"):]] = {b: d for b in banks if (h := _hash(b)) and (d := img.authenticode(data, {"sm3_256": "sm3"}.get(b, b)))}
    return out


def _w4(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    events = [e for e in (m.log.events if m.log else []) if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION]
    if not events or not m.bundle.list("esp/files/"):
        return None, []
    banks = sorted({b for e in events for b in e.digests})
    files = esp_hashes(m, banks)
    same, changed, missing, builtin, ev = [], [], [], [], []
    by_lower = {k.lower(): k for k in files}
    for e in events:
        path = e.decoded.get("file_path")
        hits = [p for p, hs in files.items() if any(hs.get(b) == d for b, d in e.digests.items())]
        label = path or f"event {e.index} (no file path: loaded from memory or firmware)"
        # The file at the path that booted decides; an identical copy elsewhere (a fallback loader)
        # must not hide a change to the booted file itself.
        at_path = by_lower.get(path.replace("\\", "/").lstrip("/").lower()) if path else None
        if e.decoded.get("firmware_volume"):        # from the firmware's own flash: never on the ESP
            builtin.append(f"event {e.index}")
            ev.append(Evidence(f"event {e.index}", "built into the firmware (firmware volume), not a file on the ESP",
                               "eventlog PCR 4"))
        elif at_path and at_path not in hits:
            changed.append(label)
            ev.append(Evidence(label, "file on the ESP differs from what booted"
                               + (f" (an unchanged copy remains at {', '.join(hits)})" if hits else ""),
                               "eventlog PCR 4 / esp"))
        elif hits:
            same.append(label)
            ev.append(Evidence(label, f"same Authenticode hash as {', '.join(hits)}", "eventlog PCR 4 / esp"))
        else:
            missing.append(label)
            ev.append(Evidence(label, "not found on the ESP", "eventlog PCR 4"))
    # A kernel loaded from memory has no path. If such a program is missing while a kernel on the
    # ESP matches no measurement of this boot, the kernel on disk was most likely replaced since boot
    # (an update waiting for the next restart). Say whether the firmware would accept the new one.
    from bcic.predict import is_kernel
    measured = {d for e in events for d in e.digests.values()}
    pathless = [lbl for lbl in missing if lbl.startswith("event ")]
    if pathless:
        for name, hs in files.items():
            if is_kernel(name) and not set(hs.values()) & measured:
                old = pathless.pop() if pathless else None   # the booted kernel it replaced: one story, not two
                if old:
                    missing.remove(old)
                    ev = [Evidence(x.label, f"the kernel this boot ran; {name} on the ESP has replaced it", x.source)
                          if x.label == old else x for x in ev]
                changed.append(f"{name} (on disk now, not the kernel this boot ran"
                               + (f", {old.split(' (')[0]}" if old else "") + ": probably an update waiting for a restart)")
                ev.append(Evidence(name, "kernel on the ESP matches no PCR 4 measurement of this boot; " + _next_boot(m, name),
                                   "esp / eventlog PCR 4"))
    on_disk = len(events) - len(builtin)
    srcs = [_src("Authenticode hash of each ESP file", f"{len(files)} programs hashed", "now"),
            _src("PCR 4 digests", f"{on_disk} boot programs from disk measured, {len(same)} found unchanged"
                 + (f"; {len(builtin)} built into the firmware" if builtin else ""), "boot")]
    expert = (f"{len(same)} of {on_disk} PCR 4 programs from disk found on the ESP with the same hash"
              + (f"; changed since boot: {', '.join(changed)}" if changed else "")
              + (f"; not on the ESP: {', '.join(missing)}" if missing else "")
              + (f"; built into the firmware, so never on the ESP: {', '.join(builtin)}" if builtin else "") + ".")
    if changed:
        f = make("W4.ESP", "amber", CAT, texts, expert, variant="changed", evidence=ev, witnesses=["W4"])
    elif same:
        f = make("W4.ESP", "green", CAT, texts, expert, evidence=ev, witnesses=["W4"])
    else:
        f = make("W4.ESP", "info", CAT, texts, expert, variant="notfound", evidence=ev, witnesses=["W4"])
    return Witness("W4", "The boot programs on disk are the ones that ran", not changed if same else None, srcs, f.id), [f]


def _next_boot(m: Model, name: str) -> str:
    """Would the firmware accept this ESP program at the next boot, under today's db and dbx (H1 model)?"""
    from bcic import predict as pr
    data = m.bundle.read("esp/files/" + name)
    img = pe.parse(data)
    h = img.authenticode(data) if img.ranges else None
    if h is None or "db" not in m.vars:
        return "not checked"
    ok, entry, why = pr.approve(h, pr.signatures(img, h), pr.entries(m.vars["db"].data),
                                pr.entries(m.vars["dbx"].data) if "dbx" in m.vars else [])
    if m.vars.get("SecureBoot") is not None and m.vars["SecureBoot"].as_bool() is False:
        return "Secure Boot is off, so it will start regardless"
    return f"next boot: approved by {entry.label}" if ok and entry else f"next boot: would be refused ({why})"


# --- W5: Machine Owner Keys, W6: SBAT level ------------------------------------------------------------

def _w5(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    var = m.vars.get("MokListRT")
    events = [e for e in (m.log.events if m.log else []) if e.pcr == 14 and e.type == EV_IPL
              and e.data.rstrip(b"\0") == b"MokList"]
    if var is None or not events:
        return None, []
    e = events[-1]
    same = all((h := _hash(bank)) is None or h(var.data) == d for bank, d in e.digests.items())
    srcs = [_src("MokListRT variable", f"{len(var.data)} bytes", "now"),
            _src("PCR 14 MokList measurement", "same contents" if same else "different contents", "boot")]
    expert = ("MokListRT hashes to the PCR 14 MokList digest." if same
              else "MokListRT does not hash to the PCR 14 MokList digest: changed since boot.")
    f = make("W5.MOK", "green" if same else "amber", CAT, texts, expert, variant="agree" if same else None,
             witnesses=["W5"])
    return Witness("W5", "Machine Owner Keys are what the computer started with", same, srcs, f.id), [f]


def _w6(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    var = m.vars.get("SbatLevelRT")
    measured = [a for a in m.authorities if a.name == "SbatLevel"]
    if var is None or not measured:
        return None, []
    then = measured[-1].data
    same = var.data == then
    show = lambda b: b.decode("utf-8", "replace").splitlines()[0] if b else "(empty)"  # noqa: E731
    srcs = [_src("SbatLevelRT variable", show(var.data), "now"), _src("PCR 7 SbatLevel", show(then), "boot")]
    f = make("W6.SBAT", "green" if same else "amber", CAT, texts,
             f"SbatLevelRT {show(var.data)!r} now, {show(then)!r} at boot.", variant="agree" if same else None,
             witnesses=["W6"])
    return Witness("W6", "Boot loader revocation level is what the computer started with", same, srcs, f.id), [f]


# --- W8: fwupd's view ---------------------------------------------------------------------------------

def _w8(m: Model, texts: Texts, found) -> tuple[Witness | None, list[Finding]]:
    raw = m.bundle.read("fwupd/security.json")
    try:
        attrs = {a["AppstreamId"]: a.get("HsiResult") for a in json.loads(raw)["SecurityAttributes"]} if raw else {}
    except (ValueError, KeyError, TypeError):
        attrs = {}
    if not attrs:
        return None, []
    ours = {f.id: f for f in found}
    pairs = []
    sb = m.vars.get("SecureBoot")
    if "org.fwupd.hsi.Uefi.SecureBoot" in attrs and sb is not None and sb.as_bool() is not None:
        pairs.append(("Uefi.SecureBoot", attrs["org.fwupd.hsi.Uefi.SecureBoot"],
                      "enabled" if sb.as_bool() else "not-enabled"))
    if "org.fwupd.hsi.Uefi.Pk" in attrs and "PK" in m.stores:
        pairs.append(("Uefi.Pk", attrs["org.fwupd.hsi.Uefi.Pk"],
                      "invalid" if "SB.PK.TEST" in ours else "valid"))
    if "org.fwupd.hsi.Uefi.Db" in attrs and "db" in m.stores:
        pairs.append(("Uefi.Db", attrs["org.fwupd.hsi.Uefi.Db"],
                      "valid" if "uefi-ca-2023" in trusted_ids(m)["db"] else "invalid"))
    if "org.fwupd.hsi.Tpm.ReconstructionPcr0" in attrs and m.pcr_rows:
        pcr0 = [r for r in m.pcr_rows if r.pcr == 0]
        if pcr0:
            pairs.append(("Tpm.ReconstructionPcr0", attrs["org.fwupd.hsi.Tpm.ReconstructionPcr0"],
                          "valid" if all(r.status == "match" for r in pcr0) else "invalid"))
    if not pairs:
        return None, []
    differ = [(k, theirs, mine) for k, theirs, mine in pairs if theirs != mine]
    srcs = [_src(f"fwupd {k}", theirs, "now") for k, theirs, _ in pairs] + \
           [_src(f"bcic {k}", mine, "now") for k, _, mine in pairs]
    w = Witness("W8", "fwupd and bcic agree on the platform's security", not differ, srcs,
                "W8.FWUPD" if differ else None)
    if not differ:
        return w, []
    expert = "; ".join(f"{k}: fwupd says {t}, bcic says {mn}" for k, t, mn in differ) + "."
    return w, [make("W8.FWUPD", "info", CAT, texts, expert,
                    params={"items": [k for k, _, _ in differ]},
                    evidence=[Evidence(k, f"fwupd {t} / bcic {mn}", "fwupd/security.json") for k, t, mn in differ],
                    witnesses=["W8"])]
