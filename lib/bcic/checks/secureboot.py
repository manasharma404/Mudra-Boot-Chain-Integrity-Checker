"""SB.* findings: Secure Boot state and the Platform Key (docs/FINDINGS.md)."""

from __future__ import annotations

from bcic.findings import Evidence, Finding, Texts, make
from bcic.model import Model

CAT = "secureboot"
MODE_VARS = ("SecureBoot", "SetupMode", "AuditMode", "DeployedMode")


def check(m: Model, texts: Texts) -> list[Finding]:
    if m.bundle.manifest.get("efi") is False:
        return []
    return [*_state(m, texts), *_platform_key(m, texts)]


def _state(m: Model, texts: Texts) -> list[Finding]:
    values = {n: (m.vars[n].as_bool() if n in m.vars else None) for n in MODE_VARS}
    evidence = [Evidence(n, m.vars[n].data.hex(), "efivars") for n in MODE_VARS if n in m.vars]
    facts = ", ".join(f"{n}={'absent' if v is None else int(v)}" for n, v in values.items())
    sb, setup = values["SecureBoot"], values["SetupMode"]
    if setup:
        return [make("SB.STATE", "red", CAT, texts, f"{facts}: Setup Mode is on, so any key can be enrolled.",
                     variant="setup", evidence=evidence)]
    if sb is None:
        return [make("SB.STATE", "amber", CAT, texts, f"{facts}: SecureBoot variable unreadable or absent.",
                     variant="unknown", evidence=evidence)]
    if not sb:
        return [make("SB.STATE", "amber", CAT, texts, f"{facts}: Secure Boot is off.",
                     variant="off", evidence=evidence)]
    mode = "deployed mode" if values["DeployedMode"] else "audit mode" if values["AuditMode"] else "user mode"
    return [make("SB.STATE", "green", CAT, texts, f"{facts} ({mode}).", evidence=evidence)]


def _platform_key(m: Model, texts: Texts) -> list[Finding]:
    store = m.stores.get("PK")
    if store is None or not store.certs:
        return []
    out = []
    entry, pk = store.certs[0]
    evidence = [Evidence("PK subject", pk.subject, "efivars/PK"), Evidence("PK issuer", pk.issuer, "efivars/PK"),
                Evidence("PK sha256", pk.sha256, "efivars/PK"), Evidence("PK owner GUID", entry.owner, "efivars/PK")]
    if pk.is_test_key:
        out.append(make("SB.PK.TEST", "red", CAT, texts,
                        f"PK subject or issuer contains the test marker {pk.test_marker!r}: {pk.subject}",
                        evidence=evidence, refs=["https://www.binarly.io/blog/pkfail-untrusted-platform-keys-undermine-secure-boot-on-uefi-ecosystem"]))
    defaults = m.stores.get("PKDefault")
    factory = defaults is not None and any(c.sha256 == pk.sha256 for _, c in defaults.certs)
    vendor = (m.dmi.get("sys_vendor") or "").split()[0:1]
    named = bool(vendor) and vendor[0].lower().strip(".,") in f"{pk.subject} {pk.issuer}".lower()
    how = ("same as the factory default (PKDefault)" if factory
           else f"names the maker ({vendor[0]})" if named else "neither the factory default nor named for the maker")
    variant = None if (factory or named) else "custom"
    out.append(make("SB.PK.OWNER", "info", CAT, texts,
                    f"PK {pk.subject_cn or pk.subject!r} ({pk.key}, until {pk.not_after}): {how}.",
                    variant=variant, params={"subject": pk.subject_cn or pk.subject}, evidence=evidence))
    return out
