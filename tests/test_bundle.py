"""Bundle loader (B1c): directories and quick-capture tarballs, checksums, collection issues."""

from __future__ import annotations

import tarfile
from pathlib import Path

import pytest

from bcic import bundle
from bundles import DB_FILE, complete, fixture_files, manifest, sums, write_dir, write_tar


def ids(b: bundle.Bundle) -> list[str]:
    return [i.id for i in b.issues]


@pytest.fixture
def files() -> dict[str, bytes]:
    return complete(fixture_files())


def test_directory_bundle_loads_clean(tmp_path: Path, files) -> None:
    b = bundle.load(write_dir(tmp_path / "b", files))
    assert b.kind == "directory"
    assert b.issues == []
    assert b.manifest["version"] == 1
    assert b.read("eventlog/binary_bios_measurements") == files["eventlog/binary_bios_measurements"]
    assert b.read("no/such/file") is None


def test_tarball_loads_clean_and_strips_its_top_folder(tmp_path: Path, files) -> None:
    b = bundle.load(write_tar(tmp_path / "c.tar.gz", files))
    assert b.kind == "tarball"
    assert b.issues == []
    assert b.read(DB_FILE) == files[DB_FILE]


def test_tarball_without_a_top_folder(tmp_path: Path, files) -> None:
    b = bundle.load(write_tar(tmp_path / "c.tar.gz", files, top=""))
    assert b.issues == []


def test_efivars_and_pcrs(tmp_path: Path, files) -> None:
    b = bundle.load(write_dir(tmp_path / "b", files))
    v = b.efivars()
    assert set(v) >= {"db", "SecureBoot"}
    assert v["SecureBoot"].as_bool() is True
    pcrs = b.pcrs()
    assert list(pcrs) == ["sha256"]
    assert len(pcrs["sha256"]) == 24
    assert all(len(x) == 32 for x in pcrs["sha256"].values())


def test_tpm2_pcrread_fallback(tmp_path: Path, files) -> None:
    del files["pcrs/sha256.txt"]
    files["pcrs/tpm2_pcrread.txt"] = (b"  sha1:\n    0 : 0x" + b"AB" * 20 + b"\n"
                                      b"  sha256:\n    0 : 0x" + b"00" * 32 + b"\n    7 : 0x" + b"11" * 32 + b"\n")
    b = bundle.load(write_dir(tmp_path / "b", complete(files)))
    assert b.pcrs() == {"sha1": {0: b"\xab" * 20}, "sha256": {0: bytes(32), 7: b"\x11" * 32}}


def test_errors_txt_becomes_col_missing(tmp_path: Path, files) -> None:
    files["errors.txt"] = b"/sys/kernel/security/tpm0/binary_bios_measurements\tmissing or unreadable\nfwupdmgr\tnot installed\n"
    b = bundle.load(write_dir(tmp_path / "b", complete(files)))
    missing = [i for i in b.issues if i.id == "COL.MISSING"]
    assert [(i.params["source"], i.params["reason"]) for i in missing] == [
        ("/sys/kernel/security/tpm0/binary_bios_measurements", "missing or unreadable"),
        ("fwupdmgr", "not installed"),
    ]
    assert all(i.severity == "info" for i in missing)


def test_core_file_absent_without_an_error_line_is_col_missing(tmp_path: Path, files) -> None:
    del files["eventlog/binary_bios_measurements"]
    b = bundle.load(write_dir(tmp_path / "b", complete(files)))
    assert [i.params["source"] for i in b.issues if i.id == "COL.MISSING"] == ["eventlog/binary_bios_measurements"]


def test_changed_file_is_col_checksum(tmp_path: Path, files) -> None:
    files[DB_FILE] = files[DB_FILE][:-1] + b"\x00"   # edited after the sums were made
    b = bundle.load(write_dir(tmp_path / "b", files))
    [issue] = [i for i in b.issues if i.id == "COL.CHECKSUM"]
    assert issue.severity == "amber"
    assert issue.params["changed"] == [DB_FILE]


def test_added_and_removed_files_are_col_checksum(tmp_path: Path, files) -> None:
    files["extra.txt"] = b"added later"
    del files["errors.txt"]
    b = bundle.load(write_dir(tmp_path / "b", files))
    [issue] = [i for i in b.issues if i.id == "COL.CHECKSUM"]
    assert issue.params["added"] == ["extra.txt"]
    assert issue.params["removed"] == ["errors.txt"]


def test_missing_sha256sums_is_col_checksum(tmp_path: Path, files) -> None:
    del files["SHA256SUMS"]
    b = bundle.load(write_dir(tmp_path / "b", files))
    assert ids(b) == ["COL.CHECKSUM"]


@pytest.mark.parametrize("bad", [None, b"not json", manifest(format="other"), manifest(version=2), b"[1]"])
def test_bad_manifest_is_col_bundle_red(tmp_path: Path, files, bad) -> None:
    if bad is None:
        del files["manifest.json"]
    else:
        files["manifest.json"] = bad
    files["SHA256SUMS"] = sums({k: v for k, v in files.items() if k != "SHA256SUMS"})
    b = bundle.load(write_dir(tmp_path / "b", files))
    assert b.fatal
    assert any(i.id == "COL.BUNDLE" and i.severity == "red" for i in b.issues)


def test_not_uefi_is_col_noefi(tmp_path: Path) -> None:
    b = bundle.load(write_dir(tmp_path / "b", complete(fixture_files(), efi=False)))
    assert "COL.NOEFI" in ids(b)


def test_unreadable_input_is_fatal(tmp_path: Path) -> None:
    junk = tmp_path / "junk.tar.gz"
    junk.write_bytes(b"this is not gzip")
    assert bundle.load(junk).fatal
    assert bundle.load(tmp_path / "does-not-exist").fatal


def test_unsafe_tar_members_are_skipped(tmp_path: Path, files) -> None:
    link = tarfile.TarInfo("bcic-capture-test/efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
    escape = tarfile.TarInfo("bcic-capture-test/../../evil.sh")
    escape.size = 4
    absolute = tarfile.TarInfo("/tmp/evil")
    absolute.size = 4
    path = write_tar(tmp_path / "c.tar.gz", files, extra=[link, escape, absolute])
    b = bundle.load(path)
    assert not b.fatal
    [issue] = [i for i in b.issues if i.id == "COL.BUNDLE"]
    assert issue.severity == "amber"
    assert len(issue.params["skipped"]) == 3
    assert b.read("efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c") is None
    assert not (tmp_path / "evil.sh").exists()


@pytest.mark.skipif(not hasattr(Path, "symlink_to"), reason="no symlinks")
def test_symlink_in_directory_bundle_is_skipped(tmp_path: Path, files) -> None:
    root = write_dir(tmp_path / "b", files)
    outside = tmp_path / "secret"
    outside.write_bytes(b"secret")
    try:
        (root / "efivars" / "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c").symlink_to(outside)
    except OSError:
        pytest.skip("cannot create symlinks here")
    b = bundle.load(root)
    assert b.read("efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c") is None
    assert any(i.id == "COL.BUNDLE" for i in b.issues)


def test_oversized_member_is_skipped(tmp_path: Path, files, monkeypatch) -> None:
    monkeypatch.setattr(bundle, "MAX_FILE", 1000)
    b = bundle.load(write_tar(tmp_path / "c.tar.gz", files))
    [issue] = [i for i in b.issues if i.id == "COL.BUNDLE"]
    assert any("eventlog/binary_bios_measurements" in s for s in issue.params["skipped"])
