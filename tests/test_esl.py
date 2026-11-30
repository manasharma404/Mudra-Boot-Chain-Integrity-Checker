"""efivarfs files, EFI signature lists and certificates (B1b)."""

from __future__ import annotations

import datetime as dt
import json
import random
import shutil
import subprocess
import warnings
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from bcic import certs
from bcic.parsers import efivar, esl

ROOT = Path(__file__).resolve().parent.parent
ESL = ROOT / "fixtures" / "esl"
KNOWLEDGE = ROOT / "knowledge"
MICROSOFT = "77fa9abd-0359-4d32-bd60-28f4e78f784b"
SHIM = "605dab50-e046-4300-abb6-3dd810dd8b23"


@pytest.fixture(scope="module")
def known() -> certs.Knowledge:
    return certs.load_knowledge(KNOWLEDGE / "microsoft-certs.json")


# --- efivarfs ---------------------------------------------------------------------------------

def test_efivar_attribute_word_and_names() -> None:
    var = efivar.parse((ESL / "db-efivar.bin").read_bytes())
    assert var.attributes == 0x27
    assert var.attribute_names == ["NON_VOLATILE", "BOOTSERVICE_ACCESS", "RUNTIME_ACCESS",
                                   "TIME_BASED_AUTHENTICATED_WRITE_ACCESS"]
    assert len(var.data) == 3096 - 4
    assert var.problems == []


def test_efivar_filename() -> None:
    assert efivar.split_filename("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f") == (
        "db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f")
    assert efivar.split_filename("Boot0001-8be4df61-93ca-11d2-aa0d-00e098032b8c")[0] == "Boot0001"
    assert efivar.split_filename("not-a-variable") is None


def test_efivar_too_short_is_a_problem() -> None:
    var = efivar.parse(b"\x07\x00")
    assert var.problems and var.data == b""


def test_efivar_scalars() -> None:
    assert efivar.parse(b"\x06\x00\x00\x00\x01").as_bool() is True
    assert efivar.parse(b"\x06\x00\x00\x00\x00").as_bool() is False
    assert efivar.parse(b"\x06\x00\x00\x00").as_bool() is None
    assert efivar.parse(b"\x07\x00\x00\x00\x04\x00\x00\x00\x03\x00").as_u16_list() == [4, 0, 3]


# --- signature lists --------------------------------------------------------------------------

def test_db_efivar_has_two_microsoft_certificates(known) -> None:
    db = esl.parse(efivar.parse((ESL / "db-efivar.bin").read_bytes()).data)
    assert db.problems == []
    assert [s.type_name for s in db.lists] == ["x509", "x509"]
    entries = db.entries()
    assert [e.owner for e in entries] == [MICROSOFT, MICROSOFT]
    ids = [certs.identify(certs.parse_cert(e.data), known).known_id for e in entries]
    assert ids == ["uefi-ca-2011", "uefi-ca-2023"]


def test_mixed_adds_one_sha256_list() -> None:
    db = esl.parse(efivar.parse((ESL / "mixed.bin").read_bytes()).data)
    assert db.problems == []
    assert [s.type_name for s in db.lists] == ["x509", "x509", "sha256"]
    last = db.lists[2]
    assert len(last.entries) == 1 and last.entries[0].owner == SHIM
    assert len(last.entries[0].data) == 32


def test_h_esl_is_one_sha256_zero_entry() -> None:
    db = esl.parse((ESL / "h.esl").read_bytes())
    assert db.problems == []
    assert [s.type_name for s in db.lists] == ["sha256"]
    assert [e.data for e in db.entries()] == [bytes(32)]


@pytest.mark.parametrize("name,cert_id", [("a.esl", "uefi-ca-2011"), ("b.esl", "uefi-ca-2023")])
def test_bare_esl_files(name: str, cert_id: str, known) -> None:
    db = esl.parse((ESL / name).read_bytes())
    assert db.problems == []
    [entry] = db.entries()
    assert certs.identify(certs.parse_cert(entry.data), known).known_id == cert_id


def test_unknown_signature_type_is_reported_with_its_guid() -> None:
    blob = bytearray((ESL / "h.esl").read_bytes())
    blob[0:16] = bytes(range(16))
    db = esl.parse(bytes(blob))
    assert db.lists[0].type_name == "other"
    assert db.lists[0].type_guid == "03020100-0504-0706-0809-0a0b0c0d0e0f"


def test_invalid_list_sizes_are_problems() -> None:
    good = (ESL / "h.esl").read_bytes()
    for bad in (good[:-1], good[:20], good[:16] + b"\xff\xff\xff\xff" + good[20:],
                good[:24] + b"\x00\x00\x00\x00" + good[28:]):
        db = esl.parse(bad)
        assert db.problems, bad.hex()


def test_empty_database_is_fine() -> None:
    db = esl.parse(b"")
    assert db.lists == [] and db.problems == []


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("od") is None,
                    reason="needs bash and od for the lab prototype")
@pytest.mark.parametrize("name", ["db-efivar.bin", "mixed.bin"])
def test_walk_matches_lab_prototype(name: str) -> None:
    out = subprocess.run(["bash", str(ROOT / "prototypes" / "walk-esl.sh"), str(ESL / name)],
                         capture_output=True, text=True, timeout=30, check=True).stdout
    var = efivar.parse((ESL / name).read_bytes())
    db = esl.parse(var.data)
    kinds = {"x509": "X.509 certificate", "sha256": "SHA-256 hash"}
    expected = [f"attributes: 0x{var.attributes:02x}"] + [
        f"list @ byte {s.offset + 4}: {kinds.get(s.type_name, 'other')}, {len(s.entries)} entries "
        f"of {s.signature_size} bytes, first owner {s.entries[0].owner}"
        for s in db.lists
    ]
    assert out.splitlines() == expected


# --- certificates ------------------------------------------------------------------------------

def test_every_known_certificate_matches_the_knowledge_file(known) -> None:
    facts = json.loads((KNOWLEDGE / "microsoft-certs.json").read_text(encoding="utf-8"))
    for c in facts["certificates"]:
        info = certs.identify(certs.parse_cert((KNOWLEDGE / c["file"]).read_bytes()), known)
        assert info.problems == [], c["id"]
        assert info.known_id == c["id"]
        assert info.subject_cn == c["subject_cn"]
        assert info.issuer_cn == c["issuer_cn"]
        assert info.serial == c["serial"]
        assert info.not_before == c["not_before"]
        assert info.not_after == c["not_after"]
        assert info.key == c["key"]
        assert info.signature_hash == c["signature_hash"]
        assert info.sha1 == c["sha1"]
        assert info.sha256 == c["sha256"]
        assert info.is_test_key is False


def make_cert(cn: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(0x1234)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def test_a_microsoft_name_alone_is_not_microsoft(known) -> None:
    info = certs.identify(certs.parse_cert(make_cert("Microsoft Corporation UEFI CA 2011")), known)
    assert info.known_id is None
    assert info.key == "EC-secp256r1"


def test_test_platform_key_is_flagged(known) -> None:
    info = certs.identify(certs.parse_cert(make_cert("DO NOT TRUST - AMI Test PK")), known)
    assert info.is_test_key is True
    assert info.test_marker == "DO NOT TRUST"


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_non_standard_name_is_a_note_not_a_warning() -> None:
    # Real firmware certificates (seen on a Dell) carry 3-letter country codes; cryptography
    # warns about them. We keep the certificate and record a note instead of printing warnings.
    key = ec.generate_private_key(ec.SECP256R1())
    try:
        country = x509.NameAttribute(NameOID.COUNTRY_NAME, "IND", _validate=False)
    except TypeError:
        pytest.skip("this cryptography version cannot build such a name")
    name = x509.Name([country, x509.NameAttribute(NameOID.COMMON_NAME, "Odd Country CA")])
    now = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
    der = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
           .public_key(key.public_key()).serial_number(7)
           .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    with warnings.catch_warnings(record=True) as caught:   # only what parsing emits
        warnings.simplefilter("always")
        info = certs.parse_cert(der)
    assert info.subject_cn == "Odd Country CA"
    assert info.problems == []
    assert info.notes            # the wording differs between cryptography versions
    assert caught == []


def test_garbage_certificate_is_a_problem_but_keeps_its_fingerprint(known) -> None:
    info = certs.identify(certs.parse_cert(b"\x30\x03\x02\x01\x00"), known)
    assert info.problems
    assert len(info.sha256) == 64
    assert info.known_id is None


# --- hostile input ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(p.name for p in ESL.iterdir()))
def test_corrupted_and_truncated_lists_do_not_raise(name: str, known) -> None:
    data = (ESL / name).read_bytes()
    rng = random.Random(f"bcic:{name}")
    samples = [data[:n] for n in range(0, len(data), 7)]
    for _ in range(200):
        buf = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        samples.append(bytes(buf))
    for s in samples:
        var = efivar.parse(s)
        for blob in (s, var.data):
            for e in esl.parse(blob).entries():
                certs.identify(certs.parse_cert(e.data), known)
