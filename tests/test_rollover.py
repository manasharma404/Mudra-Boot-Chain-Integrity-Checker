"""B2a: rollover readiness (RO.*), the approving certificate, dbx, SBAT and NVRAM."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import jsonschema
import pytest

from bcic import certs
from bcic.model import authorities
from bcic.parsers.eventlog import parse
from bundles import GLOBAL, complete, efivar_file, esl_x509, fixture_files, write_dir
from test_analyse import SCHEMA, by_id
from test_esl import make_cert

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "fixtures" / "eventlog"
KNOW = ROOT / "knowledge"
DBGUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
KEK = f"efivars/KEK-{GLOBAL}"
DB = f"efivars/db-{DBGUID}"
MS_OWNER = bytes.fromhex("bd9afa775903324dbd6028f4e78f784b")   # 77fa9abd-0359-4d32-bd60-28f4e78f784b, bytes_le


def der(cert_id: str) -> bytes:
    return (KNOW / "certs" / f"{cert_id}.der").read_bytes()


def run(tmp_path: Path, files: dict[str, bytes]):
    from bcic.report import analyse
    report, code = analyse(write_dir(tmp_path / "b", complete(files)))
    jsonschema.validate(report, SCHEMA)
    return report, code


# --- the approving certificate: port of prototypes/who-approved.sh ---------------------------------

def our_authorities(path: Path) -> list[str]:
    out = []
    for a in authorities(parse(path.read_bytes()), certs.load_knowledge()):
        who = a.cert.subject_cn if a.cert and not a.cert.problems else f"value: {a.value_text}"
        out.append(f"{a.pcr} {a.name} {who}")
    return out


def prototype_authorities(path: Path) -> list[str] | None:
    if not (shutil.which("tpm2_eventlog") and shutil.which("openssl")):
        return None
    yaml = subprocess.run(["tpm2_eventlog", str(path)], capture_output=True, text=True, timeout=60).stdout
    if "VariableData: \"" not in yaml and "UnicodeName: db" in yaml:
        return None    # a tpm2_eventlog that decodes variable data: the prototype needs hex
    out = subprocess.run(["bash", str(ROOT / "prototypes" / "who-approved.sh")], input=yaml,
                         capture_output=True, text=True, timeout=60).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"PCR (\d+)\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        who = m.group(3)
        cn = re.search(r"CN ?= ?([^,]+)", who)
        rows.append(f"{m.group(1)} {m.group(2)} {cn.group(1).strip() if cn else who}")
    return rows


@pytest.mark.parametrize("name", ["event-moklisttrusted.bin", "event-postcode.bin",
                                  "event-gce-ubuntu-2104-log.bin", "event-arch-linux.bin"])
def test_authorities_match_the_lab_prototype(name: str) -> None:
    theirs = prototype_authorities(LOGS / name)
    if theirs is None:
        pytest.skip("needs tpm2_eventlog that prints variable data as hex, and openssl")
    assert [r.rstrip() for r in our_authorities(LOGS / name)] == [r.rstrip() for r in theirs]


def test_moklisttrusted_was_approved_by_uefi_ca_2011() -> None:
    # Checked in the labs with tpm2-tools 5.6 (prototypes/README.md).
    [db] = [a for a in authorities(parse((LOGS / "event-moklisttrusted.bin").read_bytes()),
                                   certs.load_knowledge()) if a.name == "db"]
    assert db.cert.known_id == "uefi-ca-2011"


# --- readiness ---------------------------------------------------------------------------------------

def stores(kek: list[str], db: list[str]) -> dict[str, bytes]:
    files = fixture_files()
    files[KEK] = efivar_file(b"".join(esl_x509(der(c), MS_OWNER) for c in kek))
    files[DB] = efivar_file(b"".join(esl_x509(der(c), MS_OWNER) for c in db))
    return files


def test_2011_only_machine_is_amber(tmp_path: Path) -> None:
    report, code = run(tmp_path, stores(["kek-2011"], ["windows-pca-2011", "uefi-ca-2011"]))
    ids = by_id(report)
    assert ids["RO.KEK2023"]["severity"] == "amber"
    assert ids["RO.DB.UEFICA2023"]["severity"] == "amber"
    assert ids["RO.DB.UEFICA2011"]["severity"] == "info"
    assert code >= 1
    ready = {r["id"]: r["present"] for r in report["readiness"]}
    assert ready == {"kek-2011": True, "kek-2023": False, "windows-pca-2011": True,
                     "windows-uefi-2023": False, "uefi-ca-2011": True, "uefi-ca-2023": False,
                     "option-rom-2023": False}
    assert {r["id"]: r.get("finding") for r in report["readiness"]}["kek-2023"] == "RO.KEK2023"


def test_a_certificate_revoked_in_dbx_is_named_as_revoked(tmp_path: Path) -> None:
    # Objective 4, "revoked" state (the BlackLotus fix): Windows PCA 2011 stays in db but dbx revokes
    # it. Found by the VM states table: the finding used to say it was not in db at all.
    files = stores(["kek-2011", "kek-2023"], ["windows-pca-2011", "uefi-ca-2011", "windows-uefi-2023",
                                              "uefi-ca-2023", "option-rom-2023"])
    files[DB.replace("db-", "dbx-")] = efivar_file(esl_x509(der("windows-pca-2011"), MS_OWNER)
                                                   + esl_x509(der("uefi-ca-2011"), MS_OWNER))
    ids = by_id(run(tmp_path, files)[0])
    assert "windows-pca-2011 (revoked in dbx), windows-uefi-2023" in ids["RO.DB.WINDOWS"]["plain"]
    assert "in db but revoked in dbx" in ids["RO.DB.UEFICA2011"]["expert"]
    assert ids["RO.KEK2023"]["severity"] == "green"


def test_migrated_machine_is_green(tmp_path: Path) -> None:
    report, _ = run(tmp_path, stores(["kek-2011", "kek-2023"],
                                     ["windows-pca-2011", "uefi-ca-2011", "windows-uefi-2023",
                                      "uefi-ca-2023", "option-rom-2023"]))
    ids = by_id(report)
    assert ids["RO.KEK2023"]["severity"] == "green"
    assert ids["RO.DB.UEFICA2023"]["severity"] == "green"
    assert all(r["present"] for r in report["readiness"])
    for f in report["findings"]:
        assert "wording pending" not in f["title"], f["id"]


def test_a_cert_merely_named_2023_does_not_count(tmp_path: Path) -> None:
    files = stores(["kek-2011"], ["uefi-ca-2011"])
    files[KEK] = efivar_file(esl_x509(make_cert("Microsoft Corporation KEK 2K CA 2023")))
    assert by_id(run(tmp_path, files)[0])["RO.KEK2023"]["severity"] == "amber"


def test_revoked_in_dbx_is_not_trusted(tmp_path: Path) -> None:
    files = stores(["kek-2011", "kek-2023"], ["uefi-ca-2011", "uefi-ca-2023"])
    files[f"efivars/dbx-{DBGUID}"] = efivar_file(esl_x509(der("uefi-ca-2023"), MS_OWNER))
    report, _ = run(tmp_path, files)
    assert by_id(report)["RO.DB.UEFICA2023"]["severity"] == "amber"
    row = [r for r in report["readiness"] if r["id"] == "uefi-ca-2023"][0]
    assert row["present"] is False


@pytest.mark.parametrize("log,severity", [("event-moklisttrusted.bin", "amber"),
                                          ("event-arch-linux.bin", "info")])
def test_boot_approver(tmp_path: Path, log: str, severity: str) -> None:
    files = fixture_files(log)
    f = by_id(run(tmp_path, files)[0])["RO.BOOT.APPROVER"]
    assert f["severity"] == severity
    if severity == "amber":
        assert "Microsoft Corporation UEFI CA 2011" in f["expert"]


def test_dbx_counts_and_nvram(tmp_path: Path) -> None:
    files = fixture_files()
    files[f"efivars/dbx-{DBGUID}"] = efivar_file((ROOT / "fixtures" / "esl" / "h.esl").read_bytes())
    files["efivars/space.txt"] = b"block_size=1 total_blocks=100000 free_blocks=5000 available_blocks=4000\n"
    ids = by_id(run(tmp_path, files)[0])
    assert ids["RO.DBX"]["severity"] == "info" and "1 revoked hash" in ids["RO.DBX"]["expert"]
    assert ids["RO.NVRAM"]["severity"] == "amber"
    files["efivars/space.txt"] = b"block_size=1 total_blocks=100000 free_blocks=60000 available_blocks=58000\n"
    assert by_id(run(tmp_path / "x", files)[0])["RO.NVRAM"]["severity"] == "info"


def test_sbat_level(tmp_path: Path) -> None:
    files = fixture_files()
    files["efivars/SbatLevelRT-605dab50-e046-4300-abb6-3dd810dd8b23"] = efivar_file(
        b"sbat,1,2024010900\nshim,4\ngrub,3\n", 6)
    f = by_id(run(tmp_path, files)[0])["RO.SBAT"]
    assert f["severity"] == "info" and "2024010900" in f["expert"]
