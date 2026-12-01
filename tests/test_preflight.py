"""Scope items: preflight (before an update) and the "Get help" Markdown export."""

from __future__ import annotations

import struct
from pathlib import Path

import jsonschema

from bcic import cli
from bcic.report import analyse
from bcic.views import markdown
from bundles import GLOBAL, complete, efivar_file, fixture_files, write_dir
from test_analyse import SCHEMA, by_id
from test_encryption import TPM_TOKEN

LSBLK = (b"NAME        TYPE FSTYPE    PARTTYPE                               SIZE MOUNTPOINT\n"
         b"nvme0n1     disk                                                 512G \n"
         b"|-nvme0n1p1 part vfat      c12a7328-f81f-11d2-ba4b-00a0c93ec93b     1G /boot\n"
         b"|-nvme0n1p3 part BitLocker ebd0a0a2-b9e5-4433-87c0-68b6b72699c7   200G \n"
         b"`-nvme0n1p4 part crypto_LUKS 0fc63daf-8483-4772-8e79-3d69d8477de4 300G \n")


def load_option(description: str) -> bytes:
    """EFI_LOAD_OPTION: Attributes, FilePathListLength, Description (UTF-16, NUL), then the path."""
    path = struct.pack("<BBH", 0x7F, 0xFF, 4)
    return struct.pack("<IH", 1, len(path)) + (description + "\0").encode("utf-16-le") + path


def dual_boot(tmp: Path, **extra: bytes) -> Path:
    files = fixture_files()
    files["system/lsblk.txt"] = LSBLK
    files[f"efivars/Boot0001-{GLOBAL}"] = efivar_file(load_option("Windows Boot Manager"))
    files[f"efivars/Boot0002-{GLOBAL}"] = efivar_file(load_option("Linux Boot Manager"))
    files["luks/nvme0n1p4.tokens.txt"] = TPM_TOKEN
    files.update(extra)
    return write_dir(tmp / "b", complete(files))


def test_preflight_names_bitlocker_and_the_tpm_disk(tmp_path: Path, capsys) -> None:
    report, code = analyse(dual_boot(tmp_path))
    jsonschema.validate(report, SCHEMA)
    f = by_id(report)["PF.BITLOCKER"]
    assert f["severity"] == "info" and "nvme0n1p3" in f["expert"] and "Boot0001" in f["expert"]
    items = {i["id"]: i for i in report["preflight"]}
    assert items["bitlocker"]["severity"] == "amber" and items["tpm-disks"]["severity"] == "amber"
    assert "nvme0n1p4" in items["tpm-disks"]["detail"]
    assert items["recovery"]["severity"] == "info"
    assert "wording pending" not in f["title"]
    assert cli.main(["preflight", str(tmp_path / "b")]) == 1          # something to prepare
    assert "BitLocker" in capsys.readouterr().out


def test_windows_without_bitlocker_is_a_note(tmp_path: Path) -> None:
    files = fixture_files()
    files[f"efivars/Boot0001-{GLOBAL}"] = efivar_file(load_option("Windows Boot Manager"))
    report, _ = analyse(write_dir(tmp_path / "b", complete(files)))
    assert by_id(report)["PF.WINDOWS"]["severity"] == "info"
    assert {i["id"]: i["severity"] for i in report["preflight"]}["bitlocker"] == "info"


def test_a_linux_only_machine_is_clear(tmp_path: Path) -> None:
    report, _ = analyse(write_dir(tmp_path / "b", complete(fixture_files())))
    ids = by_id(report)
    assert "PF.BITLOCKER" not in ids and "PF.WINDOWS" not in ids
    assert {i["id"]: i["severity"] for i in report["preflight"]}["bitlocker"] == "green"


def test_markdown_summary_is_redacted(tmp_path: Path) -> None:
    secret = "0fc63daf-8483-4772-8e79-3d69d8477de4"
    report, _ = analyse(dual_boot(tmp_path))
    report["source"]["boot_id"] = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
    report["findings"][0]["expert"] += f" partition {secret} in 8be4df61-93ca-11d2-aa0d-00e098032b8c"
    report["findings"][0]["severity"] = "amber"
    text = markdown.render(report)
    assert secret not in text and "[id removed]" in text
    assert "8be4df61-93ca-11d2-aa0d-00e098032b8c" in text           # a published UEFI GUID stays
    assert str(tmp_path) not in text and "### All checks" in text and "### Before an update" in text
    assert cli.main(["analyse", str(tmp_path / "b"), "--markdown", "-o", str(tmp_path / "s.md")]) in (0, 1, 2)
    assert (tmp_path / "s.md").read_text().startswith("## bcic ")
