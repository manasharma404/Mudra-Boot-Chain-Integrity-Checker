"""H3-lite: prove this machine's start to a second machine with a TPM quote.

1. challenge (checking machine): a fresh random nonce, so an old quote cannot be replayed.
2. quote (checked machine, root): capture a bundle, then ask the TPM for a temporary attestation key
   (AK, under a temporary endorsement key) and have it sign PCRs 0-7 together with the nonce.
   Temporary objects only, flushed at the end: nothing is written to the TPM's storage.
3. verify (checking machine, no TPM needed): bcic's own code checks that
   - the signature over the quote (TPMS_ATTEST) verifies with the AK's public key,
   - the quote carries this nonce (freshness), is a quote, and selects PCRs 0-7 of the bank,
   - the bundle's event log replays to exactly the PCR digest the TPM signed.
   tpm2_checkquote, when installed, is a cross-check only.

Honest limit (reported as AT.KEY): the AK is not chained to the TPM maker's endorsement certificate
(that needs the EK certificate and a credential-activation round trip), so a machine that fakes a
whole software TPM could fake a quote too. It does stop the common case: a report edited, or made
up, by software on a machine whose real TPM signs.

TPMS_ATTEST (TPM 2.0 Library, Part 2, big-endian): magic u32 0xFF544347, type u16 (0x8018 = quote),
qualifiedSigner TPM2B_NAME, extraData TPM2B (the nonce), clockInfo (clock u64, resetCount u32,
restartCount u32, safe u8), firmwareVersion u64, then TPMS_QUOTE_INFO: pcrSelect TPML_PCR_SELECTION
(count u32, each hash u16, sizeofSelect u8, bitmap), pcrDigest TPM2B.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MAGIC, ST_QUOTE = 0xFF544347, 0x8018
ALG = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384", 0x000D: "sha512"}
ALG_ID = {v: k for k, v in ALG.items()}
PCRS = list(range(8))
FILES = ("quote.msg", "quote.sig", "ak.pem", "quote.json")


# --- 1. challenge -------------------------------------------------------------------------------------

def new_nonce() -> str:
    return os.urandom(32).hex()


def read_nonce(value: str) -> bytes:
    """A nonce given as hex, or as a file holding hex (what `bcic attest challenge` writes)."""
    p = Path(value)
    text = p.read_text().strip() if p.is_file() else value.strip()
    raw = bytes.fromhex(text)
    if not 16 <= len(raw) <= 64:
        raise ValueError("a nonce is 16 to 64 bytes, given as hex")
    return raw


# --- 2. quote (runs on the checked machine; the only part that talks to a TPM) -----------------------

def make_quote(nonce: bytes, out: Path, bank: str = "sha256", env: dict | None = None) -> None:
    """Temporary EK and AK, then a quote over PCRs 0-7 of BANK with NONCE. Writes FILES into OUT."""
    out.mkdir(parents=True, exist_ok=True)
    work = out / ".tpm"
    work.mkdir(exist_ok=True)
    e = dict(os.environ, **(env or {}))

    def tpm(*args: str) -> None:
        r = subprocess.run(list(args), cwd=work, env=e, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"{args[0]} failed: {(r.stderr or r.stdout).strip()[-400:]}")
    def flush() -> None:                  # the kernel's resource manager does this between commands;
        for kind in ("-t", "-s"):         # without one (swtpm, /dev/tpm0) the few object slots fill up
            subprocess.run(["tpm2_flushcontext", kind], cwd=work, env=e, capture_output=True, timeout=60)
    try:
        tpm("tpm2_createek", "-c", "ek.ctx", "-G", "rsa", "-u", "ek.pub")
        flush()
        tpm("tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "rsa", "-g", "sha256", "-s", "rsassa",
            "-u", str(out / "ak.pem"), "-f", "pem", "-n", "ak.name")
        flush()
        tpm("tpm2_quote", "-c", "ak.ctx", "-l", f"{bank}:" + ",".join(map(str, PCRS)), "-q", nonce.hex(),
            "-g", "sha256", "-m", str(out / "quote.msg"), "-s", str(out / "quote.sig"))   # TPMT_SIGNATURE
    finally:
        flush()
        shutil.rmtree(work, ignore_errors=True)
    (out / "quote.json").write_text(json.dumps({"format": "bcic-quote", "version": 1, "bank": bank,
                                                "pcrs": PCRS, "signature": "TPMT_SIGNATURE, RSASSA SHA-256"}, indent=2) + "\n")


# --- 3. verify (pure Python, no TPM) -------------------------------------------------------------------

@dataclass
class Attest:
    magic_ok: bool = False
    nonce: bytes = b""
    reset_count: int | None = None
    restart_count: int | None = None
    clock: int | None = None
    firmware_version: int | None = None
    selection: dict[str, list[int]] = field(default_factory=dict)
    pcr_digest: bytes = b""
    problems: list[str] = field(default_factory=list)


def parse_attest(data: bytes) -> Attest:
    """TPMS_ATTEST for a quote, bounds-checked; never raises."""
    a, off = Attest(), 0

    def take(n: int) -> bytes:
        nonlocal off
        if off + n > len(data):
            raise ValueError(f"runs past the end at byte {off} (needs {n} more)")
        chunk = data[off:off + n]
        off += n
        return chunk

    def u(fmt: str) -> int:
        return struct.unpack(">" + fmt, take(struct.calcsize(fmt)))[0]
    try:
        magic, kind = u("I"), u("H")
        a.magic_ok = magic == MAGIC and kind == ST_QUOTE
        if not a.magic_ok:
            a.problems.append(f"not a TPM quote (magic 0x{magic:08x}, type 0x{kind:04x})")
            return a
        take(u("H"))                                        # qualifiedSigner
        a.nonce = take(u("H"))
        a.clock, a.reset_count, a.restart_count = u("Q"), u("I"), u("I")
        take(1)                                             # safe
        a.firmware_version = u("Q")
        for _ in range(u("I")):
            alg, size = u("H"), u("B")
            bits = take(size)
            a.selection[ALG.get(alg, f"alg_0x{alg:04x}")] = [i for i in range(size * 8) if bits[i // 8] >> (i % 8) & 1]
        a.pcr_digest = take(u("H"))
    except ValueError as exc:
        a.problems.append(f"quote: {exc}")
    return a


def unwrap_signature(sig: bytes) -> tuple[bytes | None, str]:
    """TPMT_SIGNATURE (big-endian): sigAlg u16 (0x0014 RSASSA), hash u16 (0x000B SHA-256), TPM2B size + bytes."""
    if len(sig) < 6:
        return None, "the signature file is too short"
    alg, hash_alg, size = struct.unpack(">HHH", sig[:6])
    if alg != 0x0014 or hash_alg != 0x000B:
        return None, f"the signature is not RSASSA with SHA-256 (algorithm 0x{alg:04x}, hash 0x{hash_alg:04x})"
    if 6 + size != len(sig):
        return None, "the signature's length does not match its file"
    return sig[6:], ""


def signature_ok(msg: bytes, sig: bytes, ak_pem: bytes) -> tuple[bool, str]:
    try:
        key = serialization.load_pem_public_key(ak_pem)
    except ValueError:
        return False, "the attestation key is not a readable public key"
    if not isinstance(key, rsa.RSAPublicKey):
        return False, "the attestation key is not RSA (bcic asks for RSA)"
    raw, why = unwrap_signature(sig)
    if raw is None:
        return False, why
    sig = raw
    try:
        key.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
        return True, f"RSA-{key.key_size} PKCS#1 v1.5 SHA-256 signature verifies"
    except InvalidSignature:
        return False, "the signature does not verify: the quote was changed, or signed by another key"


@dataclass
class Result:
    bank: str = ""
    signed: bool = False
    fresh: bool = False
    selection_ok: bool = False
    replay_ok: bool | None = None
    quoted_digest: str = ""
    replayed_digest: str = ""
    ak_sha256: str = ""
    attest: Attest | None = None
    notes: list[str] = field(default_factory=list)
    cross_check: str = ""

    @property
    def ok(self) -> bool:
        return self.signed and self.fresh and self.selection_ok and self.replay_ok is True


def verify(qdir: Path, nonce: bytes, replay=None) -> Result:
    """Check the quote in QDIR against NONCE and, given a bcic Replay of the bundle's log, the PCRs."""
    res = Result()
    try:
        msg, sig, ak = ((qdir / n).read_bytes() for n in ("quote.msg", "quote.sig", "ak.pem"))
        meta = json.loads((qdir / "quote.json").read_text())
    except (OSError, ValueError) as exc:
        res.notes.append(f"quote files missing or unreadable: {exc}")
        return res
    res.bank = str(meta.get("bank", "sha256"))
    res.ak_sha256 = hashlib.sha256(ak).hexdigest()
    res.signed, why = signature_ok(msg, sig, ak)
    res.notes.append(why)
    a = res.attest = parse_attest(msg)
    res.notes += a.problems
    if not a.magic_ok or a.problems:
        res.signed = res.signed and a.magic_ok
        return res
    res.fresh = a.nonce == nonce
    if not res.fresh:
        res.notes.append("the quote carries a different nonce: it was made for another challenge")
    res.selection_ok = a.selection.get(res.bank) == PCRS and len(a.selection) == 1
    if not res.selection_ok:
        res.notes.append(f"the quote selects {a.selection}, not PCRs 0-7 of {res.bank}")
    res.quoted_digest = a.pcr_digest.hex()
    if replay is not None and res.bank in replay.sizes:
        values = b"".join(replay.pcrs.get(res.bank, {}).get(i, replay.start_value(res.bank, i)) for i in PCRS)
        res.replayed_digest = hashlib.sha256(values).hexdigest()
        res.replay_ok = res.replayed_digest == res.quoted_digest
    elif replay is not None:
        res.replay_ok = False
        res.notes.append(f"the event log has no {res.bank} bank to compare with")
    else:
        res.replay_ok = False
        res.notes.append("the bundle has no event log, so nothing ties this quote to the report")
    res.cross_check = checkquote(qdir, nonce)
    return res


def checkquote(qdir: Path, nonce: bytes) -> str:
    """tpm2_checkquote's opinion, when it is installed (a cross-check; bcic's own check decides)."""
    if shutil.which("tpm2_checkquote") is None:
        return "tpm2_checkquote not installed"
    r = subprocess.run(["tpm2_checkquote", "-u", str(qdir / "ak.pem"), "-m", str(qdir / "quote.msg"),
                        "-s", str(qdir / "quote.sig"), "-g", "sha256", "-q", nonce.hex()],
                       capture_output=True, text=True, timeout=60)
    return "tpm2_checkquote agrees: signature and nonce verify" if r.returncode == 0 else \
        f"tpm2_checkquote rejects it: {(r.stderr or r.stdout).strip()[-200:]}"
