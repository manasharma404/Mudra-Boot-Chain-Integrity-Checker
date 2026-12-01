"""Mudra's per-mode headline, line and button: one typical outcome per start, wording filled in."""

from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest

from bcic import modes
from bcic.findings import load_texts, make
from bcic.report import analyse
from bundles import GLOBAL, complete, efivar_file, fixture_files, write_dir
from test_analyse import SCHEMA

TEXTS = load_texts()


def f(fid: str, severity: str, variant: str | None = None):
    return make(fid, severity, "secureboot", TEXTS, "", variant=variant)


@pytest.mark.parametrize("found,fatal,want", [
    ([], True, "unreadable"),
    ([f("MB.REPLAY", "red"), f("SB.STATE", "amber", "off")], False, "problem"),
    ([f("SB.STATE", "amber", "off")], False, "off"),
    ([f("W4.ESP", "amber", "changed"), f("RO.KEK2023", "amber")], False, "updated"),
    ([f("RO.KEK2023", "amber")], False, "not-ready"),
    ([f("RO.NVRAM", "amber", "low")], False, "attention"),
    ([f("SB.STATE", "green"), f("RO.NVRAM", "info")], False, "secure"),
])
def test_outcome(found, fatal, want) -> None:
    assert modes.outcome(found, fatal) == want


def test_every_outcome_and_mode_has_wording() -> None:
    report = {"verdict": {"title": "T", "plain": "P"}, "findings": [], "history": {"records": [{}]}}
    for out in modes.OUTCOMES:
        got = modes.texts_for(report, out, TEXTS)
        assert set(got) == {"verdict", *modes.MODES}
        for mode, w in got.items():
            assert w["title"] and w["lead"] and w["cta"], (out, mode)
            assert "{" not in w["title"] + w["lead"] + w["cta"], (out, mode, w)    # every blank filled
            for text in (w["title"], w["lead"], w["cta"]):                       # sentences start right
                assert text[0].isupper() or text[0].isdigit(), (out, mode, text)


def test_a_real_report_carries_its_modes(tmp_path: Path) -> None:
    files = fixture_files()
    files[f"efivars/SecureBoot-{GLOBAL}"] = efivar_file(b"\x00")         # Secure Boot off ...
    report, _ = analyse(write_dir(tmp_path / "b", complete(files)))
    jsonschema.validate(report, SCHEMA)
    # ... but the event log says it was on at start-up: W1 disagrees (red), so this is a problem.
    assert report["outcome"] == "problem"
    m = report["modes"]
    assert m["verdict"]["title"] == report["verdict"]["title"]
    assert m["plain"]["title"] == "Something is wrong" and m["plain"]["lead"].endswith("in plain words.")
    assert m["history"]["title"] == "Every start, on record" and "No starts" in m["history"]["lead"]
    assert m["expert"]["cta"] == "See the evidence"


def test_the_numbers_come_from_this_start(tmp_path: Path) -> None:
    report, _ = analyse(write_dir(tmp_path / "b", complete(fixture_files())))
    facts = modes.facts(report)
    assert facts["checks"] == len(report["findings"])
    assert facts["events"] == len(report["events"]) and facts["events"] > 0
    lead = modes.texts_for(report, "secure", TEXTS)["expert"]["lead"]      # the general Expert line
    assert f"{facts['events']} measurements" in lead and f"{facts['pcrs']} PCRs" in lead
