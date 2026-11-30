"""B6: the rollover impact predictor (H1)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import uuid
from pathlib import Path

import jsonschema
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from bcic import bundle, certs, cli
from bcic import predict as pr
from bcic.model import build
from bcic.parsers import efivar, esl, pe
from bcic.parsers.eventlog import EV_NO_ACTION, parse
from bcic.report import analyse
from bundles import GLOBAL, complete, efivar_file, fixture_files, write_dir
from test_analyse import SCHEMA, by_id
from test_encryption import TPM_TOKEN
from test_eventlog import agile_event, spec_id
from test_pe import STUB, image_event, needs_stub

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "fixtures" / "eventlog" / "event-moklisttrusted.bin"
DBGUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
CAPTURES = sorted(p for p in (ROOT / "captures").iterdir()
                  if p.name.endswith(".tar.gz") or (p.is_dir() and (p / "manifest.json").exists()))


def measured(log, name: str) -> bytes:
    """The variable as PCR 7 measured it (EV_EFI_VARIABLE_DRIVER_CONFIG; authority events are also "db")."""
    return [e for e in log.events if e.pcr == 7 and e.type == 0x80000001
            and e.decoded.get("variable_name") == name][-1].decoded["variable_data"]


def consistent_bundle(tmp: Path, **extra) -> Path:
    """A fixture bundle whose PK/KEK/db/dbx files are exactly what its log measured (W2 agrees)."""
    files = fixture_files()
    log = parse(files["eventlog/binary_bios_measurements"])
    for name, guid in (("PK", GLOBAL), ("KEK", GLOBAL), ("db", DBGUID), ("dbx", DBGUID)):
        files[f"efivars/{name}-{guid}"] = efivar_file(measured(log, name))
    files.update(extra)
    return write_dir(tmp / "b", complete(files))


def model_of(path: Path):
    return build(bundle.load(path), certs.load_knowledge())


# --- 1: update files ---------------------------------------------------------------------------------

def test_signed_update_header_is_skipped() -> None:
    payload = pr.esl_for(["uefi-ca-2023"])
    blob = b"\x07\xea" + bytes(14)                                  # EFI_TIME
    cert = struct.pack("<IHH", 24 + 300, 0x0200, 0x0EF1) + uuid.UUID(pr.PKCS7_GUID).bytes_le + bytes(300)
    out, notes = pr.strip_auth_header(blob + cert + payload)
    assert out == payload and notes
    assert pr.strip_auth_header(payload) == (payload, [])           # a bare list is used as it is


# --- 2: append with EDK2 de-duplication --------------------------------------------------------------------

def test_append_drops_duplicates_and_appends_new_lists() -> None:
    db = efivar.parse((ROOT / "fixtures" / "esl" / "db-efivar.bin").read_bytes()).data   # 2011 + 2023 CA
    new, added, dropped = pr.append(db, pr.esl_for(["uefi-ca-2023"]))
    assert (new, added, dropped) == (db, 0, 1)
    new, added, dropped = pr.append(db, pr.esl_for(["uefi-ca-2023", "option-rom-2023"]))
    assert (added, dropped) == (1, 1)
    assert new[:len(db)] == db and esl.parse(new).problems == []
    assert [s.type_name for s in esl.parse(new).lists] == ["x509", "x509", "x509"]


def test_same_certificate_with_another_owner_is_not_a_duplicate() -> None:
    db = pr.esl_for(["uefi-ca-2011"])
    other = pr.esl_for(["uefi-ca-2011"], owner="00000000-0000-0000-0000-000000000001")
    assert pr.append(db, other)[1:] == (1, 0)                       # EDK2 compares owner + data


# --- 3: PCR 7 ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: p.name)
def test_no_change_reproduces_the_tpm(path: Path) -> None:
    m = model_of(path)
    p = pr.predict(m, "nothing", [])
    for bank, value in p.current.items():
        assert value == m.actual_pcrs[bank][7]                     # our PCR 7 replay = the real TPM
    assert p.predicted == p.current


def test_add_2023_pcr7_matches_an_independent_replay(tmp_path: Path) -> None:
    path = consistent_bundle(tmp_path)
    m = model_of(path)
    p = pr.predict(m, "add-2023", [(v, pr.esl_for(ids)) for v, ids in pr.SCENARIOS["add-2023"]])
    assert p.changes == {"KEK": (1, 0), "db": (3, 0)}
    # Independent: fold PCR 7 by hand with the new KEK and db written as fresh UEFI_VARIABLE_DATA.
    log = parse((ROOT / "fixtures" / "eventlog" / "event-moklisttrusted.bin").read_bytes())
    new = {"KEK": measured(log, "KEK") + pr.esl_for(["kek-2023"]),
           "db": measured(log, "db") + pr.esl_for(["windows-uefi-2023", "uefi-ca-2023", "option-rom-2023"])}
    pcr = bytes(32)
    for e in log.events:
        if e.pcr != 7 or e.type == EV_NO_ACTION:
            continue
        name = e.decoded.get("variable_name")
        if e.type == 0x80000001 and name in new:
            body = (uuid.UUID(e.decoded["variable_guid"]).bytes_le + len(name).to_bytes(8, "little")
                    + len(new[name]).to_bytes(8, "little") + name.encode("utf-16-le") + new[name])
            d = hashlib.sha256(body).digest()
        else:
            d = e.digests["sha256"]
        pcr = hashlib.sha256(pcr + d).digest()
    assert p.predicted["sha256"] == pcr
    assert p.predicted != p.current


# --- 4: approval, as EDK2 decides it ------------------------------------------------------------------------

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)


def ca(cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return key, cert


def leaf(issuer, cn: str) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(issuer[1].subject).public_key(key.public_key()).serial_number(2)
            .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=365)).sign(issuer[0], hashes.SHA256()))


@pytest.fixture(scope="module")
def pki():
    a, b = ca("Test UEFI CA 2011"), ca("Test UEFI CA 2023")
    return a, b, leaf(a, "shim signer 2011"), leaf(b, "shim signer 2023")


def entry(cert: x509.Certificate) -> pr.DbEntry:
    from cryptography.hazmat.primitives.serialization import Encoding
    return pr.DbEntry(bytes(16) + cert.public_bytes(Encoding.DER), cert, None)


def test_first_allowed_signature_approves(pki) -> None:
    a, b, la, lb = pki
    sigs = [pr.Signature(True, [la]), pr.Signature(True, [lb])]
    ok, who, _ = pr.approve(b"h" * 32, sigs, [entry(a[1]), entry(b[1])], [])
    assert ok and who.label == "Test UEFI CA 2011"


def test_dual_signed_image_is_rejected_when_either_ca_is_in_dbx(pki) -> None:
    # EDK2: a signature that chains to a dbx certificate rejects the whole image, even though the
    # other signature chains to a db certificate (the open question of the H1 experiment).
    a, b, la, lb = pki
    db = [entry(a[1]), entry(b[1])]
    for order in ([la, lb], [lb, la]):
        sigs = [pr.Signature(True, [c]) for c in order]
        assert pr.approve(b"h" * 32, sigs, db, [entry(a[1])])[0] is False


def test_same_name_different_key_is_not_the_ca(pki) -> None:
    a, b, la, lb = pki
    impostor = ca("Test UEFI CA 2011")
    assert pr.approve(b"h" * 32, [pr.Signature(True, [la])], [entry(impostor[1])], [])[0] is False


def test_image_hash_rules(pki) -> None:
    h = hashlib.sha256(b"image").digest()
    hash_entry = pr.DbEntry(bytes(16) + h, None, h)
    assert pr.approve(h, [], [hash_entry], [])[:2] == (True, hash_entry)
    assert pr.approve(h, [], [hash_entry], [hash_entry])[0] is False
    a, b, la, lb = pki
    assert pr.approve(h, [pr.Signature(True, [la])], [entry(a[1])], [hash_entry])[0] is False


def test_a_signature_over_another_image_does_not_count(pki) -> None:
    a, b, la, lb = pki
    assert pr.approve(b"h" * 32, [pr.Signature(False, [la])], [entry(a[1])], [])[0] is False


# --- 5: which boot programs the model can judge --------------------------------------------------------------

SHA256_TYPE = "c1c41626-504c-4092-aca9-41f936934328"


def hash_esl(*hashes: bytes) -> bytes:
    """A db or dbx list of SHA-256 program hashes (owner all zeros)."""
    return (uuid.UUID(SHA256_TYPE).bytes_le + struct.pack("<III", 28 + 48 * len(hashes), 0, 48)
            + b"".join(bytes(16) + h for h in hashes))


def boot_bundle(tmp: Path, events: list[bytes], esp: dict[str, bytes], db: bytes = b"", secure_boot: int = 1) -> Path:
    """Fixture variables with this db and SecureBoot, a log of just these PCR 4 events, these ESP files."""
    files = fixture_files()
    files["eventlog/binary_bios_measurements"] = spec_id([(0x000B, 32)]) + b"".join(events)
    files.update({"esp/files/" + k: v for k, v in esp.items()})
    files[f"efivars/db-{DBGUID}"] = efivar_file(db)
    files[f"efivars/SecureBoot-{GLOBAL}"] = efivar_file(bytes([secure_boot]))
    return write_dir(tmp / "b", complete(files))


def stub_and_hash() -> tuple[bytes, bytes]:
    data = STUB.read_bytes()
    return data, pe.parse(data).authenticode(data)


@needs_stub
def test_kernel_replaced_since_boot_is_judged_for_the_next_boot(tmp_path: Path) -> None:
    # The teammate's case: the booted kernel was loaded from memory (no path) and the vmlinuz on the
    # ESP is a newer one. The next boot loads that file, so that is the one to judge.
    data, h = stub_and_hash()
    path = boot_bundle(tmp_path, [image_event(None, hashlib.sha256(b"old kernel").digest())],
                       {"vmlinuz-linux": data}, db=hash_esl(h))
    p = pr.predict(model_of(path), "nothing", [])
    assert [(g.name, g.replaced, g.after[0]) for g in p.programs] == [("vmlinuz-linux", True, True)]
    assert p.unchecked == []
    report, _ = analyse(path, prediction=("revoke it", [("dbx", hash_esl(h))]))
    f = by_id(report)["H1.BOOT"]
    assert f["severity"] == "red" and "vmlinuz-linux" in f["expert"]


@needs_stub
def test_a_program_missing_from_the_capture_is_not_claimed(tmp_path: Path) -> None:
    data, h = stub_and_hash()
    events = [image_event("\\EFI\\test\\boot.efi", h), image_event("\\EFI\\gone.efi", hashlib.sha256(b"x").digest())]
    path = boot_bundle(tmp_path, events, {"EFI/test/boot.efi": data}, db=hash_esl(h))
    report, _ = analyse(path, prediction=("nothing", []))
    jsonschema.validate(report, SCHEMA)
    f = by_id(report)["H1.BOOT"]
    assert f["severity"] == "info" and "gone.efi" in f["expert"] and "wording pending" not in f["title"]
    assert report["prediction"]["unchecked"] == [{"name": "\\EFI\\gone.efi", "reason": pr.NOT_IN_CAPTURE}]
    assert [b["name"] for b in report["prediction"]["boot"]] == ["EFI/test/boot.efi"]


@needs_stub
def test_a_program_db_does_not_approve_is_not_called_refused(tmp_path: Path) -> None:
    # Shim or MOK let it start, not db, so the db model cannot call it refused. Only dbx, which shim
    # checks as well, can be held against it.
    data, h = stub_and_hash()
    path = boot_bundle(tmp_path, [image_event("\\EFI\\test\\boot.efi", h)], {"EFI/test/boot.efi": data})
    report, _ = analyse(path, prediction=("nothing", []))
    assert by_id(report)["H1.BOOT"]["severity"] == "info"
    assert report["prediction"]["unchecked"][0]["reason"] == pr.NOT_BY_DB
    report, _ = analyse(path, prediction=("revoke it", [("dbx", hash_esl(h))]))
    assert by_id(report)["H1.BOOT"]["severity"] == "red"


def firmware_event(digest: bytes) -> bytes:
    """An application from the firmware's own flash: PIWG firmware volume (4/7) + firmware file (4/6)."""
    dp = (struct.pack("<BBH", 4, 7, 20) + bytes(16) + struct.pack("<BBH", 4, 6, 20) + bytes(16)
          + struct.pack("<BBH", 0x7F, 0xFF, 4))
    return agile_event(4, 0x80000003, [(0x000B, digest)], struct.pack("<QQQQ", 0x1000, 0x2000, 0, len(dp)) + dp)


@needs_stub
def test_a_program_built_into_the_firmware_always_runs(tmp_path: Path) -> None:
    # Seen on the teammate's Dell (event 43). EDK2 gives images from the firmware volume ALWAYS_EXECUTE
    # before any db or dbx check, so no update blocks them, not even one that lists their hash.
    data, h = stub_and_hash()
    vendor = hashlib.sha256(b"vendor app").digest()
    path = boot_bundle(tmp_path, [firmware_event(vendor), image_event("\\EFI\\test\\boot.efi", h)],
                       {"EFI/test/boot.efi": data}, db=hash_esl(h))
    report, _ = analyse(path, prediction=("revoke it", [("dbx", hash_esl(vendor))]))
    jsonschema.validate(report, SCHEMA)
    assert by_id(report)["H1.BOOT"]["severity"] == "green"
    assert report["prediction"]["unchecked"] == []
    assert [(b["boots"], b.get("note")) for b in report["prediction"]["boot"]] == [(True, pr.BUILT_IN), (True, None)]


@needs_stub
def test_secure_boot_off_cannot_block_start_up(tmp_path: Path) -> None:
    data, h = stub_and_hash()
    path = boot_bundle(tmp_path, [image_event("\\EFI\\test\\boot.efi", h)], {"EFI/test/boot.efi": data}, secure_boot=0)
    report, _ = analyse(path, prediction=("revoke it", [("dbx", hash_esl(h))]))
    jsonschema.validate(report, SCHEMA)
    f = by_id(report)["H1.BOOT"]
    assert f["severity"] == "info" and "wording pending" not in f["title"]
    assert report["prediction"]["boot"] == [] and report["prediction"]["unchecked"] == []


# --- 6: the report, consequences and the command line ---------------------------------------------------------

def test_report_prediction_validates_and_warns_luks(tmp_path: Path) -> None:
    path = consistent_bundle(tmp_path, **{"luks/nvme0n1p2.tokens.txt": TPM_TOKEN})
    changes = [(v, pr.esl_for(ids)) for v, ids in pr.SCENARIOS["add-2023"]]
    report, _ = analyse(path, prediction=("scenario add-2023", changes))
    jsonschema.validate(report, SCHEMA)
    ids = by_id(report)
    assert ids["W2.POLICY"]["severity"] == "green"                # the bundle really is what booted
    assert "LUKS.AT.RISK" not in ids                               # so only the update puts the disk at risk
    assert ids["H1.PCR7"]["severity"] == "info" and "changes" in ids["H1.PCR7"]["expert"]
    assert ids["H1.LUKS"]["severity"] == "amber"
    assert report["prediction"]["luks"] == [{"device": "nvme0n1p2", "pcrs": [7], "affected": True}]
    for f in report["findings"]:
        assert "wording pending" not in f["title"], f["id"]


def test_prediction_from_the_variables_a_vm_ended_up_with(tmp_path: Path) -> None:
    # The ground truth (vm/ground-truth.sh) predicts twice: from the update, and from the bytes the VM
    # really ended up with. When the firmware wrote exactly the EDK2 append, the two agree.
    base = consistent_bundle(tmp_path / "before")
    m = model_of(base)
    changes = [(v, pr.esl_for(ids)) for v, ids in pr.SCENARIOS["add-2023"]]
    after = {n: (m.vars[n].data if n in m.vars else b"") for n in pr.VAR_GUID}
    for var, payload in changes:
        after[var] = pr.append(after[var], payload)[0]
    from_vars = pr.predict(m, "vars", [], replace=after)
    assert from_vars.predicted == pr.predict(m, "add-2023", changes).predicted
    assert sorted(from_vars.replaced) == ["KEK", "db"]
    assert pr.predict(m, "same", [], replace=dict(after, KEK=m.vars["KEK"].data, db=m.vars["db"].data)).replaced == []
    # The command line takes the variables from another bundle.
    other = consistent_bundle(tmp_path / "after", **{f"efivars/KEK-{GLOBAL}": efivar_file(after["KEK"]),
                                                     f"efivars/db-{DBGUID}": efivar_file(after["db"])})
    assert cli.predict_cmd([str(base), "--vars-from", str(other), "--json", "-o", str(tmp_path / "p.json")]) in (0, 1, 2)
    report = json.loads((tmp_path / "p.json").read_text())
    assert [r["predicted"] for r in report["prediction"]["pcr7"]] == [from_vars.predicted[b].hex() for b in sorted(from_vars.predicted)]
    assert cli.predict_cmd([str(base), "--scenario", "add-2023", "--vars-from", str(other)]) == cli.EXIT_USAGE


def test_cli_predict_refuses_bad_inputs(tmp_path: Path, capsys) -> None:
    # Found by the error sweep: a missing update file crashed; random bytes and a missing bundle for
    # --vars-from gave a confident answer. Each is now "could not analyse", with the reason.
    base = str(consistent_bundle(tmp_path))
    junk = tmp_path / "junk.bin"
    junk.write_bytes(bytes(range(256)) * 8)
    for args in (["--update", str(tmp_path / "missing.esl")], ["--update", str(junk)],
                 ["--vars-from", str(tmp_path / "nowhere")], ["--vars-from", str(LOG.parent)]):
        assert cli.predict_cmd([base, *args, "--json"]) == cli.EXIT_COULD_NOT_ANALYSE, args
        err = capsys.readouterr().err
        assert "bcic predict:" in err and "Traceback" not in err


def test_cli_predict(tmp_path: Path, capsys) -> None:
    path = consistent_bundle(tmp_path)
    assert cli.predict_cmd([str(path), "--scenario", "revoke-uefi-2011", "--json"]) in (0, 1, 2)
    upd = tmp_path / "update.esl"
    upd.write_bytes(pr.esl_for(["uefi-ca-2023"]))
    assert cli.predict_cmd([str(path), "--update", str(upd), "--var", "db", "--expert"]) in (0, 1, 2)
    assert "H1.PCR7" in capsys.readouterr().out
    assert cli.predict_cmd([str(path)]) == cli.EXIT_USAGE


@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: p.name)
def test_real_captures(path: Path) -> None:
    m = model_of(path)
    p = pr.predict(m, "add-2023", [(v, pr.esl_for(ids)) for v, ids in pr.SCENARIOS["add-2023"]])
    if p.model_matches_log is not None:
        assert p.model_matches_log is True                        # the model reproduces the logged approver
    have_2023 = {c.known_id for _, c in m.stores["db"].certs} >= {"uefi-ca-2023"} if "db" in m.stores else False
    if have_2023 and "kek-2023" in {c.known_id for _, c in m.stores["KEK"].certs}:
        assert p.predicted == p.current                           # already installed: nothing changes
