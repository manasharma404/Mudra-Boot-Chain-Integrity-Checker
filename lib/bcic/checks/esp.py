"""RO.SHIM.SIGNERS: which Microsoft CAs signed the boot loaders on the EFI system partition.

A boot program's certificate table holds one or more PKCS#7 signatures (a shim can be dual-signed,
by the 2011 and the 2023 CA). For every certificate inside each signature we check, with the CA's
public key, whether a known Microsoft CA issued it: a cryptographic check, never a name match.
After June 2026 new shims are signed with the 2023 CA only, so a machine whose shim carries only
a 2011 signature and that lacks a 2023-signed one is on the old chain.
"""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model
from bcic.parsers import pe

CAT = "rollover"
KNOWLEDGE = Path(__file__).resolve().parents[3] / "knowledge"
THIRD_PARTY = ("uefi-ca-2011", "uefi-ca-2023")


def ms_cas(ids: tuple[str, ...] = THIRD_PARTY) -> dict[str, x509.Certificate]:
    return {i: x509.load_der_x509_certificate((KNOWLEDGE / "certs" / f"{i}.der").read_bytes()) for i in ids}


def signer_cas(img: pe.PeImage, cas: dict[str, x509.Certificate]) -> set[str]:
    """Ids of the CAs that directly issued a certificate in any of the image's signatures."""
    found: set[str] = set()
    for sig in img.signatures:
        if sig.type != pe.WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            continue
        try:
            certs = pkcs7.load_der_pkcs7_certificates(sig.data)
        except Exception:
            continue
        for c in certs:
            for cid, ca in cas.items():
                try:
                    c.verify_directly_issued_by(ca)
                except Exception:
                    continue
                found.add(cid)
    return found


def check(m: Model, texts: Texts, cas: dict[str, x509.Certificate] | None = None) -> list[Finding]:
    cas = cas if cas is not None else ms_cas()
    signed: dict[str, set[str]] = {}
    for rel in m.bundle.list("esp/files/"):
        data = m.bundle.read(rel)
        img = pe.parse(data)
        if img.signatures:
            ids = signer_cas(img, cas)
            if ids:
                signed[rel[len("esp/files/"):]] = ids
    if not signed:
        return []
    ev = [Evidence(path, ", ".join(sorted(ids)), "esp") for path, ids in sorted(signed.items())]
    desc = "; ".join(f"{p}: {', '.join(sorted(i))}" for p, i in sorted(signed.items()))
    has_2023 = any("uefi-ca-2023" in i for i in signed.values())
    dual = any(set(THIRD_PARTY) <= i for i in signed.values())
    files = sorted(signed)
    if not has_2023:
        return [make("RO.SHIM.SIGNERS", "amber", CAT, texts,
                     f"Microsoft-signed boot loaders on the ESP, by CA: {desc}. None carries a 2023 signature.",
                     variant="2011only", params={"files": files}, evidence=ev)]
    return [make("RO.SHIM.SIGNERS", "info", CAT, texts,
                 f"Microsoft-signed boot loaders on the ESP, by CA: {desc}.",
                 variant=None if dual else "2023", params={"files": files}, evidence=ev)]
