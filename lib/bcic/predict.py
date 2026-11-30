"""H1: predict what a Secure Boot database update would do before it is installed.

Model: EDK2 (the firmware code OVMF and much PC firmware derive from), as read from
SecurityPkg/Library/AuthVariableLib/AuthService.c (FilterSignatureList) and
SecurityPkg/Library/DxeImageVerificationLib/{DxeImageVerificationLib.c, Measurement.c} on
30 November 2026. Real firmware may differ; the report says which machines it was checked on.

1. The update: an EFI_VARIABLE_AUTHENTICATION_2 header (EFI_TIME, then a WIN_CERTIFICATE_UEFI_GUID
   whose dwLength covers the signature) is skipped; the rest is a signature list (ESL).
2. Append write with EDK2's de-duplication: a new entry is dropped when an existing list of the same
   type and entry size holds the same EFI_SIGNATURE_DATA (owner GUID + data). Surviving entries
   form new lists appended after the existing data; empty lists vanish.
3. That variable's PCR 7 event (UEFI_VARIABLE_DATA) is rebuilt and PCR 7 replayed for every bank.
4. Approval, per boot program, signatures in table order: a signature that chains to an X.509
   certificate in dbx rejects the whole program; otherwise the first signature that chains to a db
   certificate approves it and that db entry is what PCR 7 records (once per boot); the program's
   own hash in dbx rejects it, in db approves it. "Chains to" is modelled as: the certificate is
   inside the signature, or issued one of the certificates inside it (verified with its key).
   Programs from the firmware volume always run (IMAGE_FROM_FV is ALWAYS_EXECUTE, before any db or
   dbx check). A program db does not approve today was let in by something else (shim, MOK), so only
   dbx, which shim checks too, is held against it; otherwise it is listed as not checked. With
   Secure Boot off nothing is checked. A kernel that replaced the booted one since boot (W4) is
   judged as the program the next boot loads.
   Limits: certificate-hash (X509_SHA256) dbx entries and dbt time-stamps are not modelled.
5. Consequences: TPM-sealed disks bound to PCR 7 ask for the recovery key once if PCR 7 changes.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from bcic.parsers import esl, pe
from bcic.parsers.eventlog import (EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_VARIABLE_AUTHORITY,
                                   EV_EFI_VARIABLE_DRIVER_CONFIG, EV_NO_ACTION)

MODEL = "EDK2 model, validated on OVMF 202608 in six lab scenarios (vm/results.tsv); other firmware may differ"
PKCS7_GUID = "4aafd29d-68df-49ee-8aa9-347d375665a7"
WIN_CERT_TYPE_EFI_GUID = 0x0EF1
X509_TYPE = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
SHA256_TYPE = "c1c41626-504c-4092-aca9-41f936934328"
MICROSOFT_OWNER = "77fa9abd-0359-4d32-bd60-28f4e78f784b"
GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
IMAGE_DB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
VAR_GUID = {"PK": GLOBAL, "KEK": GLOBAL, "db": IMAGE_DB, "dbx": IMAGE_DB}
KNOWLEDGE = Path(__file__).resolve().parents[2] / "knowledge" / "certs"
HASHES = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


# --- 1 and 2: the update and the append --------------------------------------------------------------

def strip_auth_header(data: bytes) -> tuple[bytes, list[str]]:
    """Return the signature-list payload of an update file, and notes."""
    if len(data) >= 40:
        length, _rev, ctype = struct.unpack_from("<IHH", data, 16)
        if ctype == WIN_CERT_TYPE_EFI_GUID and esl.guid(data[24:40]) == PKCS7_GUID and 24 <= length <= len(data) - 16:
            return data[16 + length:], [f"signed update: {length}-byte authentication header skipped (signature not checked)"]
    return data, []


def _lists(blob: bytes) -> list[tuple[bytes, bytes, int, list[bytes]]]:
    """(type GUID bytes, header bytes, signature size, [EFI_SIGNATURE_DATA bytes]) per list."""
    db = esl.parse(blob)
    return [(blob[s.offset:s.offset + 16], s.header, s.signature_size,
             [blob[e.offset:e.offset + s.signature_size] for e in s.entries]) for s in db.lists]


def _list_bytes(type_guid: bytes, header: bytes, ssize: int, entries: list[bytes]) -> bytes:
    return (type_guid + struct.pack("<III", 28 + len(header) + ssize * len(entries), len(header), ssize)
            + header + b"".join(entries))


def append(existing: bytes, new: bytes) -> tuple[bytes, int, int]:
    """EDK2 append write: (new variable data, entries added, duplicates dropped)."""
    old = _lists(existing)
    added = dropped = 0
    out = b""
    for t, header, ssize, entries in _lists(new):
        keep = []
        for e in entries:
            dup = any(ot == t and ossize == ssize and e in oentries for ot, _, ossize, oentries in old)
            if dup:
                dropped += 1
            else:
                keep.append(e)
        if keep:
            added += len(keep)
            out += _list_bytes(t, header, ssize, keep)
    return existing + out, added, dropped


def esl_for(cert_ids: list[str], owner: str = MICROSOFT_OWNER) -> bytes:
    """One X.509 signature list per certificate, as Microsoft's updates and virt-fw-vars write them."""
    out = b""
    for cid in cert_ids:
        der = (KNOWLEDGE / f"{cid}.der").read_bytes()
        out += _list_bytes(uuid.UUID(X509_TYPE).bytes_le, b"", 16 + len(der), [uuid.UUID(owner).bytes_le + der])
    return out


SCENARIOS = {
    "add-2023": [("KEK", ["kek-2023"]), ("db", ["windows-uefi-2023", "uefi-ca-2023", "option-rom-2023"])],
    "revoke-uefi-2011": [("dbx", ["uefi-ca-2011"])],
    "revoke-windows-pca-2011": [("dbx", ["windows-pca-2011"])],          # the BlackLotus mitigation
}


# --- 3: PCR 7 ------------------------------------------------------------------------------------------

def variable_event(guid: str, name: str, data: bytes) -> bytes:
    return uuid.UUID(guid).bytes_le + struct.pack("<QQ", len(name), len(data)) + name.encode("utf-16-le") + data


def _digest(bank: str, event_data: bytes, var_data: bytes, old_event) -> bytes:
    h = HASHES[bank]
    old_var = old_event.decoded.get("variable_data", b"")
    quirk = old_event.digests.get(bank) == h(old_var).digest() and old_event.digests.get(bank) != h(old_event.data).digest()
    return h(var_data if quirk else event_data).digest()     # quirk: firmware hashes VariableData only


def replay_pcr7(log, start: dict[str, bytes], new_vars: dict[str, bytes],
                new_authorities: list[bytes] | None) -> dict[str, bytes]:
    """PCR 7 per bank with policy variables (and optionally the db authority entries) replaced."""
    last = {}
    for e in log.events:
        if e.pcr == 7 and e.type == EV_EFI_VARIABLE_DRIVER_CONFIG and e.decoded.get("variable_name") in new_vars:
            last[e.decoded["variable_name"]] = e.index
    auth_i = 0
    out = {}
    for bank, value in start.items():
        if bank not in HASHES:
            continue
        pcr = value
        auth_i = 0
        for e in log.events:
            if e.pcr != 7 or e.type == EV_NO_ACTION or bank not in e.digests:
                continue
            d = e.digests[bank]
            name = e.decoded.get("variable_name")
            if e.type == EV_EFI_VARIABLE_DRIVER_CONFIG and name in new_vars and last.get(name) == e.index:
                d = _digest(bank, variable_event(e.decoded["variable_guid"], name, new_vars[name]), new_vars[name], e)
            elif e.type == EV_EFI_VARIABLE_AUTHORITY and name == "db" and new_authorities is not None:
                if auth_i < len(new_authorities):
                    d = HASHES[bank](variable_event(e.decoded["variable_guid"], "db", new_authorities[auth_i])).digest()
                auth_i += 1
            pcr = HASHES[bank](pcr + d).digest()
        out[bank] = pcr
    return out


# --- 4: approval ------------------------------------------------------------------------------------------

@dataclass
class Signature:
    covers_image: bool                  # the signature's digest is this image's Authenticode hash
    certs: list[x509.Certificate]       # certificates inside the PKCS#7


@dataclass
class DbEntry:
    data: bytes                         # EFI_SIGNATURE_DATA: owner GUID + certificate or hash
    cert: x509.Certificate | None
    hash: bytes | None

    @property
    def label(self) -> str:
        if self.cert is not None:
            cn = self.cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            return str(cn[0].value) if cn else self.cert.subject.rfc4514_string()
        return f"hash {self.hash.hex()[:16]}" if self.hash else "unknown entry"


def entries(blob: bytes) -> list[DbEntry]:
    out = []
    for s in esl.parse(blob).lists:
        for e in s.entries:
            raw = blob[e.offset:e.offset + s.signature_size]
            if s.type_guid == X509_TYPE:
                try:
                    out.append(DbEntry(raw, x509.load_der_x509_certificate(e.data), None))
                except Exception:
                    continue
            elif s.type_guid == SHA256_TYPE:
                out.append(DbEntry(raw, None, e.data))
    return out


def _issued_by(cert: x509.Certificate, root: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(root)
        return True
    except Exception:
        return False


def chains_to(sig: Signature, root: x509.Certificate) -> bool:
    der = root.tbs_certificate_bytes
    return sig.covers_image and any(c.tbs_certificate_bytes == der or _issued_by(c, root) for c in sig.certs)


def approve(image_hash: bytes, sigs: list[Signature], db: list[DbEntry], dbx: list[DbEntry]) -> tuple[bool, DbEntry | None, str]:
    """EDK2 DxeImageVerificationHandler: (boots, approving db entry, reason)."""
    dbx_hash = any(e.hash == image_hash for e in dbx)
    db_hash = next((e for e in db if e.hash == image_hash), None)
    if not sigs:
        if dbx_hash:
            return False, None, "its hash is in dbx"
        return (True, db_hash, "its hash is in db") if db_hash else (False, None, "unsigned and not in db")
    verified, authority = False, None
    for sig in sigs:
        if any(e.cert is not None and chains_to(sig, e.cert) for e in dbx):
            return False, None, "a signature chains to a certificate in dbx"
        if not verified:
            authority = next((e for e in db if e.cert is not None and chains_to(sig, e.cert)), None)
            verified = authority is not None
        if dbx_hash:
            return False, None, "its hash is in dbx"
        if not verified and db_hash:
            verified, authority = True, db_hash
    return (True, authority, "approved") if verified else (False, None, "no signature chains to db")


def denied(image_hash: bytes, sigs: list[Signature], dbx: list[DbEntry]) -> str | None:
    """Why dbx alone rejects a program, or None. The firmware and shim both check dbx."""
    if any(e.hash == image_hash for e in dbx):
        return "its hash is in dbx"
    if any(e.cert is not None and chains_to(s, e.cert) for s in sigs for e in dbx):
        return "a signature chains to a certificate in dbx"
    return None


def signatures(img: pe.PeImage, image_hash: bytes) -> list[Signature]:
    out = []
    for s in img.signatures:
        if s.type != pe.WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            continue
        try:
            certs = pkcs7.load_der_pkcs7_certificates(s.data)
        except Exception:
            certs = []
        out.append(Signature(image_hash in s.data, certs))
    return out


# --- the prediction ----------------------------------------------------------------------------------------

NOT_IN_CAPTURE = "its file is not in the capture"
NO_FILE_MATCH = "it has no file path and no file in the capture matches it"
NOT_BY_DB = "db does not approve it today, so shim or MOK let it start; bcic does not model those"
BUILT_IN = "the firmware runs it without checking db or dbx (EDK2)"


def is_kernel(path: str) -> bool:
    """A Linux kernel or unified kernel image on the ESP, judged by its name (vmlinuz*, EFI/Linux/*)."""
    return path.rsplit("/", 1)[-1].lower().startswith("vmlinuz") or path.lower().startswith("efi/linux/")


def secure_boot_at_boot(m) -> bool | None:
    """SecureBoot as PCR 7 recorded it at this boot, else the variable now, else None."""
    ev = [e for e in m.log.events if e.pcr == 7 and e.type == EV_EFI_VARIABLE_DRIVER_CONFIG
          and e.decoded.get("variable_name") == "SecureBoot"]
    if ev:
        return (ev[-1].decoded.get("variable_data") or b"\0")[:1] == b"\x01"
    var = m.vars.get("SecureBoot")
    return var.as_bool() if var is not None else None


@dataclass
class Program:
    name: str
    now: tuple[bool, DbEntry | None, str]
    after: tuple[bool, DbEntry | None, str]
    replaced: bool = False                                  # replaced the booted kernel since boot: the next boot loads it
    firmware: bool = False                                  # from the firmware volume: always runs


@dataclass
class Prediction:
    update: str
    changes: dict[str, tuple[int, int]]                     # variable -> (added, dropped)
    current: dict[str, bytes]                               # PCR 7 per bank, replayed from the log
    predicted: dict[str, bytes]
    programs: list[Program] = field(default_factory=list)   # judged by the model
    unchecked: list[tuple[str, str]] = field(default_factory=list)   # (program, why the model cannot judge it)
    secure_boot: bool | None = None                         # at this boot; off means the firmware checks nothing
    model_matches_log: bool | None = None                   # does the model reproduce this boot's approvers?
    notes: list[str] = field(default_factory=list)
    replaced: list[str] = field(default_factory=list)       # variables set to given bytes (predict(replace=...))


def predict(m, update_name: str, changes: list[tuple[str, bytes]],
            replace: dict[str, bytes] | None = None) -> Prediction:
    """changes: (variable, ESL to append). replace: variables to set to exactly these bytes instead (the
    ground truth's second prediction, from what a VM really ended up with). m: a bcic.model.Model."""
    if m.log is None or m.replay is None:
        raise ValueError("the bundle has no event log: nothing to predict from")
    now_vars = {n: (m.vars[n].data if n in m.vars else b"") for n in VAR_GUID}
    new_vars = dict(now_vars)
    counts = {}
    for var, payload in changes:
        new_vars[var], added, dropped = append(new_vars[var], payload)
        a0, d0 = counts.get(var, (0, 0))
        counts[var] = (a0 + added, d0 + dropped)
    replaced = [v for v, data in (replace or {}).items() if v in new_vars and data != new_vars[v]]
    new_vars.update({v: replace[v] for v in replaced})
    start = {b: m.replay.start_value(b, 7) for b in m.replay.pcrs}
    current = replay_pcr7(m.log, start, {}, None)
    p = Prediction(update_name, counts, current, current, replaced=replaced)

    # Approval for every boot program PCR 4 recorded that is on the ESP. Several files can share one
    # Authenticode hash (a signed copy and its unsigned original): take the one at the path the
    # firmware recorded, else a signed one.
    files: dict[bytes, list[tuple[str, pe.PeImage]]] = {}
    for rel in m.bundle.list("esp/files/"):
        data = m.bundle.read(rel)
        img = pe.parse(data)
        h = img.authenticode(data) if img.ranges else None
        if h:
            files.setdefault(h, []).append((rel[len("esp/files/"):], img))

    def pick(h: bytes, path: str | None) -> tuple[str, pe.PeImage]:
        options = files[h]
        if path:
            want = path.replace("\\", "/").lstrip("/").lower()
            for name, img in options:
                if name.lower() == want:
                    return name, img
        return next(((n, i) for n, i in options if i.signatures), options[0])
    db_now, dbx_now = entries(now_vars["db"]), entries(now_vars["dbx"])
    db_after, dbx_after = entries(new_vars["db"]), entries(new_vars["dbx"])
    p.secure_boot = secure_boot_at_boot(m)
    seen_now, seen_after = [], []

    def judge(name: str, img: pe.PeImage, h: bytes, replaced: bool = False) -> None:
        sigs = signatures(img, h)
        prog = Program(name, approve(h, sigs, db_now, dbx_now), approve(h, sigs, db_after, dbx_after), replaced)
        if prog.now[0]:
            p.programs.append(prog)
            if not replaced:                              # only programs that ran are in this boot's log
                for res, seen in ((prog.now, seen_now), (prog.after, seen_after)):
                    if res[0] and res[1] is not None and res[1].data not in seen:
                        seen.append(res[1].data)          # EDK2 measures each authority once per boot
        elif (why := denied(h, sigs, dbx_after)) and not denied(h, sigs, dbx_now):
            p.programs.append(Program(name, prog.now, (False, None, why), replaced))   # shim checks dbx too
        else:
            p.unchecked.append((name, NOT_BY_DB))

    pcr4 = [e for e in m.log.events if e.pcr == 4 and e.type == EV_EFI_BOOT_SERVICES_APPLICATION]
    missing = []
    for e in pcr4:
        h = e.digests.get("sha256")
        if e.decoded.get("firmware_volume"):
            runs = (True, None, BUILT_IN)
            p.programs.append(Program(f"built-in firmware program (event {e.index})", runs, runs, firmware=True))
        elif h in files:
            judge(*pick(h, e.decoded.get("file_path")), h)
        else:
            missing.append(e)
    # A kernel loaded from memory has no path. If one is missing while a kernel on the ESP matches no
    # measurement of this boot, that file replaced it since boot and is what the next boot loads (W4
    # says the same): judge it in place of the memory-loaded event. Kernels load last.
    pathless = [e for e in missing if not e.decoded.get("file_path")]
    measured = {e.digests.get("sha256") for e in pcr4}
    replacements = [(n, img, h) for h, options in files.items() if h not in measured
                    for n, img in options if is_kernel(n)] if pathless else []
    for n, img, h in replacements:
        judge(n, img, h, replaced=True)
    covered = pathless[len(pathless) - min(len(pathless), len(replacements)):]
    p.unchecked += [(e.decoded["file_path"], NOT_IN_CAPTURE) if e.decoded.get("file_path") else (f"event {e.index}", NO_FILE_MATCH)
                    for e in missing if not any(e is c for c in covered)]
    if p.unchecked:
        p.notes.append(f"{len(p.unchecked)} boot program(s) not modelled are assumed to record what they recorded at this boot")

    logged = [a.data for a in m.authorities if a.name == "db"]
    ran = [g for g in p.programs if not (g.replaced or g.firmware) and g.now[0]]
    p.model_matches_log = seen_now == logged if ran else None
    if p.model_matches_log is False:
        p.notes.append("the approval model did not reproduce this boot's logged approvers; "
                       "PCR 7 is predicted from the variable changes only")
    authorities = seen_after if (p.model_matches_log and len(seen_after) == len(logged)) else None
    if p.model_matches_log and len(seen_after) != len(logged):
        p.notes.append("the number of approving entries would change; PCR 7 is predicted from the variable changes only")
    changed = {n: v for n, v in new_vars.items() if v != now_vars[n]}
    p.predicted = replay_pcr7(m.log, start, changed, authorities)
    return p
