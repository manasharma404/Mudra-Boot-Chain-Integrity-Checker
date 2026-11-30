"""H6 crypto-agility: which algorithms the boot chain rests on, and when they expire under NIST's
post-quantum transition (knowledge/nist-ir8547.json).

Reads: the TPM's active PCR banks (tpm/getcap-pcrs.txt, else the PCR files), the hash algorithms in
the event log, the algorithms the TPM supports (tpm/getcap-algorithms.txt), and the key type and size
of every PK, KEK and db certificate.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model

CAT = "agility"
DEFAULT_NIST = Path(__file__).resolve().parents[2] / "knowledge" / "nist-ir8547.json"
PQ_NAMES = re.compile(r"ml[_-]?dsa|slh[_-]?dsa|lms|xmss|ml[_-]?kem|dilithium|sphincs", re.I)


def load_nist(path: Path = DEFAULT_NIST) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def active_banks(m: Model) -> list[str]:
    raw = (m.bundle.read("tpm/getcap-pcrs.txt") or b"").decode("utf-8", "replace")
    banks = [b for b, pcrs in re.findall(r"-\s*([a-z0-9_]+):\s*\[([^\]]*)\]", raw) if pcrs.strip()]
    return banks or sorted(m.actual_pcrs)


def tpm_algorithms(m: Model) -> list[str]:
    raw = (m.bundle.read("tpm/getcap-algorithms.txt") or b"").decode("utf-8", "replace")
    return re.findall(r"^([a-z0-9_]+):\s*$", raw, re.M)


def nist_status(key: str, nist: dict) -> str:
    family = key.split("-")[0]
    if family in nist["quantum_vulnerable"]:
        return (f"quantum-vulnerable: deprecated after {nist['deprecated_after']}, "
                f"disallowed after {nist['disallowed_after']} ({nist['document']})")
    return "not covered by the table"


def analyse(m: Model, texts: Texts, nist: dict | None = None) -> tuple[dict, list[Finding]]:
    nist = nist or load_nist()
    out: list[Finding] = []
    banks = active_banks(m)
    log_banks = [a.name for a in m.log.algorithms] if m.log else []
    algs = tpm_algorithms(m)
    keys = []
    for store in ("PK", "KEK", "db"):
        s = m.stores.get(store)
        for _, c in (s.certs if s else []):
            if c.key:
                keys.append({"store": store, "subject": c.subject_cn or c.subject, "key": c.key,
                             "not_after": c.not_after, "nist": nist_status(c.key, nist)})
    agility = {"banks": banks, "tpm_algorithms": algs, "keys": keys}

    if banks:
        ev = [Evidence("active PCR banks", ", ".join(banks), "tpm/getcap-pcrs.txt")]
        if log_banks:
            ev.append(Evidence("event log banks", ", ".join(log_banks), "eventlog"))
        if banks == ["sha1"]:
            out.append(make("CA.BANKS", "amber", CAT, texts,
                            "Only the SHA-1 PCR bank is active: measurements rely on an obsolete hash.",
                            variant="sha1only", evidence=ev))
        elif "sha1" in banks:
            out.append(make("CA.BANKS", "info", CAT, texts,
                            f"Active PCR banks: {', '.join(banks)}. SHA-1 is obsolete; the others are not.",
                            evidence=ev))
        else:
            out.append(make("CA.BANKS", "info", CAT, texts,
                            f"Active PCR banks: {', '.join(banks)}. No SHA-1 bank is active.",
                            variant="nosha1", params={"banks": banks}, evidence=ev))

    if keys:
        kinds: dict[str, int] = {}
        for k in keys:
            kinds[k["key"]] = kinds.get(k["key"], 0) + 1
        summary = ", ".join(f"{n} x {k}" for k, n in sorted(kinds.items()))
        vulnerable = sum(1 for k in keys if k["nist"].startswith("quantum-vulnerable"))
        expert = (f"{len(keys)} keys in PK, KEK and db: {summary}. {vulnerable} are quantum-vulnerable: "
                  f"{nist['document']} deprecates them after {nist['deprecated_after']} and disallows them "
                  f"after {nist['disallowed_after']}. Latest expiry: {max(k['not_after'] for k in keys)}.")
        all_2048 = set(kinds) == {"RSA-2048"}
        out.append(make("CA.KEYS", "info", CAT, texts, expert, variant=None if all_2048 else "mixed",
                        params={"summary": summary, "deprecated": nist["deprecated_after"],
                                "disallowed": nist["disallowed_after"]},
                        evidence=[Evidence(f"{k['store']} {k['subject']}", f"{k['key']}, until {k['not_after']}",
                                           f"efivars/{k['store']}") for k in keys],
                        refs=nist.get("sources", [])))
        agility["summary"] = (f"Secure Boot keys: {summary}. Every one is quantum-vulnerable. Post-quantum boot "
                              "needs new certificates, firmware that verifies new signature types, and more "
                              "variable storage.")

    if algs:
        pq = [a for a in algs if PQ_NAMES.search(a)]
        expert = (f"TPM algorithms: {', '.join(algs)}. "
                  + (f"Post-quantum: {', '.join(pq)}." if pq else
                     "None is a post-quantum algorithm; PCR hashing (SHA-256, SHA-384) stays safe, "
                     "but TPM signing and key exchange rely on RSA and ECC."))
        out.append(make("CA.TPM.ALGS", "info", CAT, texts, expert,
                        params={"count": len(algs)},
                        evidence=[Evidence("algorithms", ", ".join(algs), "tpm/getcap-algorithms.txt")]))
    return agility, out
