"""bcic fleet: one row per machine report."""

from __future__ import annotations

import json
from pathlib import Path

from bcic import cli
from bcic.fleet import table
from bcic.report import analyse
from bundles import GLOBAL, complete, efivar_file, fixture_files, write_dir


def report_file(tmp: Path, name: str, **files: bytes) -> Path:
    report, _ = analyse(write_dir(tmp / name, complete({**fixture_files(), **files})))
    out = tmp / f"{name}.json"
    out.write_text(json.dumps(report))
    return out


def test_one_row_per_machine_and_the_worst_verdict(tmp_path: Path, capsys) -> None:
    good = report_file(tmp_path, "good")
    off = report_file(tmp_path, "off", **{f"efivars/SecureBoot-{GLOBAL}": efivar_file(b"\x00")})
    reports = [json.loads(p.read_text()) for p in (good, off)]
    head, rows = table([("good.json", reports[0]), ("off.json", reports[1])])
    assert len(rows) == 2 and all(len(r) == len(head) for r in rows)
    assert {"machine", "verdict", "secure boot", "kek-2023", "W1"} <= set(head)
    assert rows[1][head.index("W1")] == "DIFFER"                 # variable says off, the boot log says on
    code = cli.main(["fleet", str(good), str(off), str(tmp_path / "missing.json")])
    out, err = capsys.readouterr()
    assert code == max({"green": 0, "amber": 1, "red": 2}[r["verdict"]["severity"]] for r in reports)
    assert "good.json" in out and "off.json" in out and "skipped" in err
    assert cli.main(["fleet", "--tsv", str(good)]) in (0, 1, 2) and "\t" in capsys.readouterr().out


def test_nothing_readable_is_exit_3(tmp_path: Path) -> None:
    junk = tmp_path / "junk.json"
    junk.write_text("{not json")
    assert cli.main(["fleet", str(junk)]) == cli.EXIT_COULD_NOT_ANALYSE
    assert cli.main(["fleet"]) == cli.EXIT_USAGE
