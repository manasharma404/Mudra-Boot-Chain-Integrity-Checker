"""The knowledge pack: the facts bcic compares against (Microsoft's certificates and fingerprints, the
NIST transition dates), signed so a changed fact cannot pass unnoticed, and updatable apart from the
program.

A pack is a folder with MANIFEST.json ({"pack", "version", "files": {path: sha256}}) and MANIFEST.sig,
an Ed25519 signature over the exact bytes of MANIFEST.json. The public key below is bcic's; the
private key stays with the maintainers (tools/knowledge-sign.py signs a pack). bcic uses the newest
pack whose signature and every file hash check out, from: $BCIC_KNOWLEDGE, /var/lib/bcic/knowledge,
~/.local/share/bcic/knowledge, and the pack shipped with the program. A pack that fails is never
used, except the shipped one, which is then reported as KN.PACK red (its facts may have been changed).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PUBLIC_KEY = "765d08a4d9ac4c4dde4671b25e1f99415b384e74dfe151a2c186c3850a835b68"   # Ed25519; the private key is not in the repository
SHIPPED = Path(__file__).resolve().parents[2] / "knowledge"


@dataclass
class Pack:
    path: Path
    version: str = ""
    valid: bool = False
    problems: list[str] = field(default_factory=list)


def verify(path: Path, public_key: str | None = None) -> Pack:
    """Check MANIFEST.sig over MANIFEST.json, then every listed file's SHA-256, and that nothing is unlisted."""
    pack = Pack(Path(path))
    man, sig = pack.path / "MANIFEST.json", pack.path / "MANIFEST.sig"
    if not man.is_file() or not sig.is_file():
        pack.problems.append("no MANIFEST.json and MANIFEST.sig: the pack is not signed")
        return pack
    raw = man.read_bytes()
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key or PUBLIC_KEY)).verify(bytes.fromhex(sig.read_text().strip()), raw)
    except (InvalidSignature, ValueError):
        pack.problems.append("the signature on MANIFEST.json does not verify with bcic's key")
        return pack
    try:
        manifest = json.loads(raw)
        files = manifest["files"]
        pack.version = str(manifest["version"])
    except (ValueError, KeyError, TypeError):
        pack.problems.append("MANIFEST.json is signed but not readable")
        return pack
    for rel, want in sorted(files.items()):
        f = pack.path / rel
        if not f.is_file():
            pack.problems.append(f"{rel}: listed but missing")
        elif hashlib.sha256(f.read_bytes()).hexdigest() != want:
            pack.problems.append(f"{rel}: changed since the pack was signed")
    listed = set(files) | {"MANIFEST.json", "MANIFEST.sig"}
    for f in sorted(pack.path.rglob("*")):
        rel = f.relative_to(pack.path).as_posix()
        if f.is_file() and rel not in listed and rel != "README.md":
            pack.problems.append(f"{rel}: not in the signed manifest")
    pack.valid = not pack.problems
    return pack


def candidates() -> list[Path]:
    env = os.environ.get("BCIC_KNOWLEDGE")
    home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "bcic" / "knowledge"
    return [p for p in ([Path(env)] if env else []) + [Path("/var/lib/bcic/knowledge"), home] if p.is_dir()]


_chosen: Pack | None = None


def active() -> Pack:
    """The pack bcic uses: the newest valid one, else the shipped one (valid or not)."""
    global _chosen
    if _chosen is None:
        shipped = verify(SHIPPED)
        best = shipped if shipped.valid else None
        for p in candidates():
            pack = verify(p)
            if pack.valid and (best is None or pack.version > best.version):
                best = pack
        _chosen = best or shipped
    return _chosen


def path(*parts: str) -> Path:
    return active().path.joinpath(*parts)
