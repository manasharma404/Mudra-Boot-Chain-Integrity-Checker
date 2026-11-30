"""The H1 lab rig's host helpers (vm/lab.py): signature lists and the dual-signed boot image."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

from bcic import predict as pr
from bcic.parsers import esl, pe
from test_pe import STUB, needs_sbsign, needs_stub, sign

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("lab", ROOT / "vm" / "lab.py")
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)


def test_lab_lists_have_the_microsoft_layout() -> None:
    der = (ROOT / "knowledge" / "certs" / "uefi-ca-2011.der").read_bytes()
    assert lab.esl([der], pr.MICROSOFT_OWNER) == pr.esl_for(["uefi-ca-2011"])
    parsed = esl.parse(lab.esl([der, der], lab.LAB_OWNER))
    assert parsed.problems == [] and len(parsed.lists) == 2


@needs_stub
@needs_sbsign
def test_dualsign_keeps_two_signatures_over_one_image(tmp_path: Path) -> None:
    signed = sign(STUB, tmp_path)                                   # signed once, by key k
    subprocess.run(["sbsign", "--detached", "--key", str(tmp_path / "k.key"), "--cert", str(tmp_path / "k.crt"),
                    "--output", str(tmp_path / "second.p7"), str(signed)], check=True, capture_output=True, timeout=60)
    out = lab.dualsign(signed.read_bytes(), (tmp_path / "second.p7").read_bytes())
    img = pe.parse(out)
    h = img.authenticode(out)
    assert len(img.signatures) == 2 and h == pe.parse(signed.read_bytes()).authenticode(signed.read_bytes())
    assert all(h in s.data for s in img.signatures)
