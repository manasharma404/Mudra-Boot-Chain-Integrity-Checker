"""LUKS.* findings: disks that unlock with the TPM, and when they will ask for the recovery key.

A LUKS volume can hold a `systemd-tpm2` token: its key is sealed by the TPM and released only
when chosen PCRs (tpm2-hash-pcrs) hold the values they had at enrolment. If PCR 7 is among them,
any change to the Secure Boot keys (PK, KEK, db, dbx) changes PCR 7, and the next start asks for
the recovery key once. The bundle holds only the token lines of `cryptsetup luksDump`.
"""

from __future__ import annotations

import re

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model

CAT = "encryption"
TOKEN = re.compile(r"^\s{1,4}(\d+):\s+(\S+)\s*$")
FIELD = re.compile(r"^\s+([A-Za-z0-9-]+):\s*(.*?)\s*$")


def parse_tokens(text: str) -> list[dict]:
    tokens: list[dict] = []
    for line in text.splitlines():
        if m := TOKEN.match(line):
            tokens.append({"slot": int(m.group(1)), "type": m.group(2), "pcrs": [], "bank": None, "pin": None})
            continue
        if not tokens or not (m := FIELD.match(line)):
            continue
        key, value = m.group(1), m.group(2)
        if key == "tpm2-hash-pcrs":
            tokens[-1]["pcrs"] = sorted({int(n) for n in re.findall(r"\d+", value) if int(n) < 24})
        elif key == "tpm2-pcr-bank":
            tokens[-1]["bank"] = value
        elif key == "tpm2-pin":
            tokens[-1]["pin"] = value.lower() == "true"
    return tokens


def tpm_volumes(m: Model) -> dict[str, list[dict]]:
    out = {}
    for rel in m.bundle.list("luks/"):
        if not rel.endswith(".tokens.txt"):
            continue
        dev = rel[len("luks/"):-len(".tokens.txt")]
        toks = [t for t in parse_tokens(m.bundle.files[rel].decode("utf-8", "replace")) if t["type"] == "systemd-tpm2"]
        if toks:
            out[dev] = toks
    return out


def check(m: Model, texts: Texts, policy_changed: bool) -> list[Finding]:
    vols = tpm_volumes(m)
    if not vols:
        return []
    desc = []
    for dev, toks in vols.items():
        for t in toks:
            pcrs = ", ".join(f"PCR {p}" for p in t["pcrs"]) or "no PCRs"
            desc.append(f"{dev}: token {t['slot']} sealed to {pcrs} ({t['bank'] or '?'} bank"
                        f"{', with PIN' if t['pin'] else ''})")
    ev = [Evidence(dev, f"{len(toks)} TPM token(s)", f"luks/{dev}.tokens.txt") for dev, toks in vols.items()]
    out = [make("LUKS.TPM", "info", CAT, texts, "; ".join(desc) + ".", evidence=ev)]
    on7 = [dev for dev, toks in vols.items() if any(7 in t["pcrs"] for t in toks)]
    if on7 and policy_changed:
        out.append(make("LUKS.AT.RISK", "amber", CAT, texts,
                        f"{', '.join(on7)} depend(s) on PCR 7, and the Secure Boot keys changed since boot (W2): "
                        "the next start will ask for the recovery key once.",
                        variant="policy", params={"volumes": on7}, evidence=ev, witnesses=["W2"]))
    return out
