"""B4: RO.SHIM.SIGNERS. Microsoft's private keys are not available, so a test CA stands in for
"UEFI CA 2011/2023"; the check itself (does this CA's key verify the signer certificate) is the same."""

from __future__ import annotations

import datetime as dt
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from bcic import bundle
from bcic.checks import esp
from bcic.findings import load_texts
from bcic.model import build
from bcic import certs
from bcic.parsers import pe
from bundles import complete, fixture_files, write_dir
from test_pe import STUB

needs = pytest.mark.skipif(STUB is None or shutil.which("sbsign") is None, reason="needs sbsign and an EFI binary")
NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)


def ca(cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def leaf(issuer_key, issuer_cert, cn: str, tmp: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(issuer_cert.subject).public_key(key.public_key()).serial_number(2)
            .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=365)).sign(issuer_key, hashes.SHA256()))
    k, c = tmp / f"{cn}.key", tmp / f"{cn}.crt"
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return k, c


def signed_by(issuer, tmp: Path, name: str) -> bytes:
    k, c = leaf(issuer[0], issuer[1], name, tmp)
    out = tmp / f"{name}.efi"
    subprocess.run(["sbsign", "--key", str(k), "--cert", str(c), "--output", str(out), str(STUB)],
                   check=True, capture_output=True, timeout=60)
    return out.read_bytes()


@needs
def test_signer_ca_is_found_cryptographically(tmp_path: Path) -> None:
    ca_a, ca_b = ca("Test UEFI CA 2011"), ca("Test UEFI CA 2023")
    data = signed_by(ca_a, tmp_path, "shim")
    img = pe.parse(data)
    assert esp.signer_cas(img, {"uefi-ca-2011": ca_a[1], "uefi-ca-2023": ca_b[1]}) == {"uefi-ca-2011"}
    impostor = ca("Test UEFI CA 2011")                  # same name, different key: not the issuer
    assert esp.signer_cas(img, {"uefi-ca-2011": impostor[1]}) == set()


def findings_for(tmp_path: Path, efi: dict[str, bytes], cas):
    files = fixture_files()
    files.update({f"esp/files/{k}": v for k, v in efi.items()})
    m = build(bundle.load(write_dir(tmp_path / "b", complete(files))), certs.load_knowledge())
    return esp.check(m, load_texts(), cas)


@needs
def test_shim_signed_by_2011_only_is_amber(tmp_path: Path) -> None:
    old, new = ca("A 2011"), ca("A 2023")
    [f] = findings_for(tmp_path, {"EFI/BOOT/BOOTX64.EFI": signed_by(old, tmp_path, "s1")},
                       {"uefi-ca-2011": old[1], "uefi-ca-2023": new[1]})
    assert f.id == "RO.SHIM.SIGNERS" and f.severity == "amber" and "BOOTX64.EFI" in f.expert


@needs
def test_a_2023_signed_shim_is_fine(tmp_path: Path) -> None:
    old, new = ca("B 2011"), ca("B 2023")
    [f] = findings_for(tmp_path, {"EFI/BOOT/BOOTX64.EFI": signed_by(old, tmp_path, "s1"),
                                  "EFI/fedora/shimx64.efi": signed_by(new, tmp_path, "s2")},
                       {"uefi-ca-2011": old[1], "uefi-ca-2023": new[1]})
    assert f.severity == "info" and "wording pending" not in f.title


def test_no_microsoft_signed_loader_no_finding(tmp_path: Path) -> None:
    assert findings_for(tmp_path, {}, esp.ms_cas()) == []


def test_real_microsoft_cas_load() -> None:
    cas = esp.ms_cas()
    assert set(cas) == {"uefi-ca-2011", "uefi-ca-2023"}
