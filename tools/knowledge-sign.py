"""Sign a knowledge pack (for the maintainers; bcic itself only verifies).

  python3 tools/knowledge-sign.py --new-key KEY.pem     make a signing key; prints the public key for
                                                        lib/bcic/knowledge.py (keep KEY.pem private,
                                                        outside the repository)
  python3 tools/knowledge-sign.py --key KEY.pem [--version V] [DIR]
                                                        write DIR/MANIFEST.json (every file's SHA-256)
                                                        and DIR/MANIFEST.sig (default DIR: knowledge/)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--new-key", metavar="KEY.pem")
    p.add_argument("--key", metavar="KEY.pem")
    p.add_argument("--version", default=dt.date.today().isoformat())
    p.add_argument("dir", nargs="?", default=str(ROOT / "knowledge"))
    a = p.parse_args()
    if a.new_key:
        out = Path(a.new_key)
        if out.exists():
            sys.exit(f"{out} exists; not overwriting a key")
        key = Ed25519PrivateKey.generate()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        print(public_hex(key))
        return 0
    if not a.key:
        sys.exit("give --key KEY.pem (or --new-key to make one)")
    key = serialization.load_pem_private_key(Path(a.key).read_bytes(), password=None)
    d = Path(a.dir)
    files = {f.relative_to(d).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
             for f in sorted(d.rglob("*")) if f.is_file()
             and f.name not in ("MANIFEST.json", "MANIFEST.sig", "README.md")}
    raw = (json.dumps({"pack": "bcic-knowledge", "version": a.version, "files": files}, indent=2) + "\n").encode()
    (d / "MANIFEST.json").write_bytes(raw)
    (d / "MANIFEST.sig").write_text(key.sign(raw).hex() + "\n")
    print(f"signed {len(files)} files, version {a.version}, key {public_hex(key)[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
