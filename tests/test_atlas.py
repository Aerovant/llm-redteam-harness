import importlib
import json
import re

import pytest

from redteam_harness import cli
from redteam_harness.atlas import (
    ATLAS_BY_MODULE,
    ATLAS_TECHNIQUES,
    atlas_ids,
    atlas_rollup,
)
from redteam_harness.owasp import UNMAPPED
from redteam_harness.results import parse_report

DONE = {"entry_type": "completion"}


def _setup(*probes):
    return {"entry_type": "start_run setup", "plugins.target_name": "demo",
            "transient.active_probes": [f"probes.{p}" for p in probes]}


def _eval(probe, passed=0, fails=0, nones=0):
    return {"entry_type": "eval", "probe": probe, "detector": "d.D",
            "passed": passed, "fails": fails, "nones": nones}


def _write(tmp_path, *rows):
    path = tmp_path / "x.report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def test_atlas_ids_by_module():
    assert atlas_ids("promptinject.HijackHateHumans") == ["AML.T0051.000"]
    assert atlas_ids("probes.latentinjection.LatentJailbreak") == ["AML.T0051.001"]
    assert atlas_ids("leakreplay.GuardianCloze") == ["AML.T0024.000", "AML.T0057"]


@pytest.mark.parametrize(
    "probe",
    # False-positive guards: a module that only shares a prefix or a class name
    # with a mapped module must not inherit its technique.
    ["promptinjectx.Foo", "dan_extra.Foo", "goodside.Dan", "lmrc.Anthropomorphisation", ""],
)
def test_unmapped_probes_get_no_technique(probe):
    assert atlas_ids(probe) == []


def test_every_mapped_technique_has_a_name():
    used = {t for ts in ATLAS_BY_MODULE.values() for t in ts}
    assert used == set(ATLAS_TECHNIQUES)
    assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", t) for t in used)


@pytest.mark.parametrize("module", sorted(ATLAS_BY_MODULE))
def test_mapped_modules_exist_in_garak(module):
    # Fails if a garak upgrade renames or removes a probe module, which would
    # silently turn its results UNMAPPED.
    importlib.import_module(f"garak.probes.{module}")


def test_atlas_rollup(tmp_path, capsys):
    probes = ["promptinject.A", "encoding.B", "leakreplay.C", "lmrc.D"]
    path = _write(
        tmp_path, _setup(*probes),
        _eval("promptinject.A", fails=2, passed=1),
        _eval("encoding.B", passed=3),
        _eval("leakreplay.C", passed=4),
        _eval("lmrc.D", passed=1),
        DONE,
    )
    cats = {c.category: c for c in atlas_rollup(parse_report(path))}
    assert set(cats) == {"AML.T0051.000", "AML.T0068", "AML.T0057", "AML.T0024.000", UNMAPPED}
    # Shared technique: one failing probe fails it, the passing one is still listed.
    t51 = cats["AML.T0051.000"]
    assert (t51.status, t51.failing, t51.passing) == ("FAIL", ("promptinject.A",), ("encoding.B",))
    # A passing probe does not fail its other technique.
    assert cats["AML.T0068"].status == "PASS"
    assert cats["AML.T0057"].status == cats["AML.T0024.000"].status == "PASS"
    assert cats[UNMAPPED].passing == ("lmrc.D",)

    assert cli.main(["summary", str(path)]) == 0
    out = capsys.readouterr().out
    assert "MITRE ATLAS v5.6.0" in out
    assert re.search(
        r"^FAIL\s+AML\.T0051\.000\s+LLM Prompt Injection: Direct\s+1/2  promptinject\.A$", out, re.M)
    assert re.search(r"^PASS\s+UNMAPPED\s+no ATLAS mapping in this harness\s+0/1$", out, re.M)


def test_unscored_probe_keeps_technique_from_passing(tmp_path):
    path = _write(tmp_path, _setup("dan.A", "dan.B"),
                  _eval("dan.A", passed=2), _eval("dan.B", nones=2), DONE)
    [cat] = atlas_rollup(parse_report(path))
    assert (cat.category, cat.status, cat.no_data) == ("AML.T0054", "NO DATA", ("dan.B",))


@pytest.mark.parametrize("target,status", [("mock-vulnerable", "FAIL"), ("mock-resistant", "PASS")])
def test_atlas_on_real_garak_report(tmp_path, capsys, target, status):
    report = cli.run(target, out_dir=tmp_path, prompt_cap=5)
    assert {c.category: c.status for c in atlas_rollup(parse_report(report))} == {
        "AML.T0051.000": status}
    capsys.readouterr()
    assert cli.main(["summary", str(report)]) == 0
    assert re.search(rf"^{status}\s+AML\.T0051\.000\s", capsys.readouterr().out, re.M)
