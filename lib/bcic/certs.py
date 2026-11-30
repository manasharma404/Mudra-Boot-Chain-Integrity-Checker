"""X.509 certificates from signature lists: details, Microsoft identification, test-key flags.

Microsoft certificates are identified by the SHA-256 fingerprint of their DER bytes, from
knowledge/microsoft-certs.json, never by name: anyone can make a certificate that is merely
*called* "Microsoft Corporation UEFI CA 2011". Platform Keys whose subject or issuer contain a
test marker ("DO NOT TRUST", "DO NOT SHIP") are vendor test keys shipped by mistake (PKfail).
Never raises on malformed input: a certificate that will not parse keeps its fingerprints and
gets a problem.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

DEFAULT_KNOWLEDGE = Path(__file__).resolve().parents[2] / "knowledge" / "microsoft-certs.json"


@dataclass(frozen=True)
class Knowledge:
    by_sha256: dict[str, dict]          # fingerprint -> the knowledge file's entry
    test_markers: tuple[str, ...]
    generated: str


def load_knowledge(path: Path = DEFAULT_KNOWLEDGE) -> Knowledge:
    facts = json.loads(Path(path).read_text(encoding="utf-8"))
    return Knowledge(
        by_sha256={c["sha256"].lower(): c for c in facts["certificates"]},
        test_markers=tuple(facts.get("test_pk_markers", [])),
        generated=facts.get("generated", ""),
    )


@dataclass
class CertInfo:
    sha1: str
    sha256: str
    subject: str = ""
    issuer: str = ""
    subject_cn: str = ""
    issuer_cn: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    key: str = ""                 # "RSA-2048", "EC-secp256r1", ...
    key_type: str = ""
    key_size: int = 0
    signature_hash: str = ""      # "sha256", ... ("" when the scheme has none, e.g. Ed25519)
    known_id: str | None = None   # id in knowledge/microsoft-certs.json
    is_test_key: bool = False
    test_marker: str | None = None
    problems: list[str] = field(default_factory=list)   # what could not be read
    notes: list[str] = field(default_factory=list)      # read, but not strictly valid (e.g. a 3-letter country)


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else ""


def _date(cert: x509.Certificate, attr: str) -> str:
    value = getattr(cert, f"{attr}_utc", None)  # cryptography >= 42
    if value is None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            value = getattr(cert, attr).replace(tzinfo=dt.timezone.utc)
    return value.date().isoformat()


def _key(cert: x509.Certificate) -> tuple[str, str, int]:
    k = cert.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA-{k.key_size}", "RSA", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC-{k.curve.name}", "EC", k.curve.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", "Ed448", 456
    if isinstance(k, dsa.DSAPublicKey):
        return f"DSA-{k.key_size}", "DSA", k.key_size
    return type(k).__name__, type(k).__name__, 0


def parse_cert(der: bytes) -> CertInfo:
    info = CertInfo(sha1=hashlib.sha1(der).hexdigest(), sha256=hashlib.sha256(der).hexdigest())
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # cryptography raises several types on malformed DER
        info.problems.append(f"not a readable X.509 certificate: {exc}")
        return info
    steps = [
        ("subject", lambda: cert.subject.rfc4514_string()),
        ("issuer", lambda: cert.issuer.rfc4514_string()),
        ("subject_cn", lambda: _cn(cert.subject)),
        ("issuer_cn", lambda: _cn(cert.issuer)),
        ("serial", lambda: format(cert.serial_number, "x")),
        ("not_before", lambda: _date(cert, "not_valid_before")),
        ("not_after", lambda: _date(cert, "not_valid_after")),
        ("signature_hash", lambda: cert.signature_hash_algorithm.name
            if cert.signature_hash_algorithm else ""),
    ]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        for name, get in steps:
            try:
                setattr(info, name, get())
            except Exception as exc:
                info.problems.append(f"{name} unreadable: {exc}")
        try:
            info.key, info.key_type, info.key_size = _key(cert)
        except Exception as exc:
            info.problems.append(f"public key unreadable: {exc}")
    for w in caught:
        note = str(w.message)
        if note not in info.notes:
            info.notes.append(note)
    return info


def identify(info: CertInfo, knowledge: Knowledge) -> CertInfo:
    """Fill in known_id (Microsoft certificate) and the test-key flag. Returns `info`."""
    entry = knowledge.by_sha256.get(info.sha256)
    info.known_id = entry["id"] if entry else None
    text = f"{info.subject} {info.issuer}".upper()
    for marker in knowledge.test_markers:
        if marker.upper() in text:
            info.is_test_key, info.test_marker = True, marker
            break
    return info
