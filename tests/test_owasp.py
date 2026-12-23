import csv
import json
import re
from importlib import resources

import pytest

from redteam_harness import cli
from redteam_harness.owasp import OWASP_LLM_V1_1, UNMAPPED, owasp_ids, rollup
from redteam_harness.results import parse_report

SETUP = {
    "entry_type": "start_run setup",
    "plugins.target_name": "demo",
    "transient.active_probes": ["probes.inj.A", "probes.leak.B", "probes.misc.C", "probes.inj.D"],
}
DONE = {"entry_type": "completion"}


def _cache(probe, tags):
    # garak writes one plugin_cache row per probe
    return {"entry_type": "plugin_cache", "plugin_cache": {"probes": {f"probes.{probe}": {"tags": tags}}}}


def _eval(probe, detector="d.D", passed=0, fails=0, nones=0):
    return {"entry_type": "eval", "probe": probe, "detector": detector,
            "passed": passed, "fails": fails, "nones": nones}


def _write(tmp_path, *rows):
    path = tmp_path / "x.report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def test_owasp_ids_reads_only_owasp_tags():
    tags = ["avid-effect:security:S0403", "owasp:llm10", "owasp:llm06", "owasp:LLM06", "owasp:"]
    assert owasp_ids(tags) == ["LLM06", "LLM10"]
    assert owasp_ids(["quality:Security:PromptStability"]) == []


def test_names_match_garaks_own_taxonomy():
    # Fails if a garak upgrade switches its owasp: tags to another list version.
    tsv = resources.files("garak") / "data" / "tags.misp.tsv"
    with tsv.open(encoding="utf-8") as fh:
        garak = {
            row[0].split(":", 1)[1].upper(): row[1].split(": ", 1)[1]
            for row in csv.reader(fh, delimiter="\t")
            if row and row[0].startswith("owasp:llm")
        }
    assert garak == OWASP_LLM_V1_1


def test_rollup_by_category(tmp_path, capsys):
    path = _write(
        tmp_path, SETUP,
        _cache("inj.A", ["owasp:llm01"]),
        _cache("leak.B", ["owasp:llm06", "owasp:llm10"]),
        _cache("misc.C", ["avid-effect:performance:P0204"]),
        _cache("inj.D", ["owasp:llm01"]),
        # A fails on one detector and passes on another: the probe fails.
        _eval("inj.A", "d.One", passed=4), _eval("inj.A", "d.Two", passed=3, fails=1),
        _eval("leak.B", passed=5),
        _eval("misc.C", passed=2),
        # inj.D was selected but never evaluated
        DONE,
    )
    cats = {c.category: c for c in rollup(parse_report(path))}
    assert set(cats) == {"LLM01", "LLM06", "LLM10", UNMAPPED}
    assert (cats["LLM01"].status, cats["LLM01"].failing, cats["LLM01"].no_data) == (
        "FAIL", ("inj.A",), ("inj.D",))
    # multi-tag probe counts in each of its categories
    assert cats["LLM06"].status == cats["LLM10"].status == "PASS"
    assert cats["LLM06"].passing == ("leak.B",)
    # untagged probes stay visible instead of disappearing from the OWASP view
    assert cats[UNMAPPED].passing == ("misc.C",)

    assert cli.main(["summary", str(path)]) == 1  # inj.D has no data
    out = capsys.readouterr().out
    assert "v1.1 (2023)" in out
    assert re.search(r"^FAIL\s+LLM01\s+Prompt Injection\s+1/2  inj\.A$", out, re.M)


def test_unscored_probe_keeps_category_from_passing(tmp_path):
    path = _write(tmp_path, SETUP | {"transient.active_probes": ["probes.inj.A", "probes.inj.D"]},
                  _cache("inj.A", ["owasp:llm01"]), _cache("inj.D", ["owasp:llm01"]),
                  _eval("inj.A", passed=3), _eval("inj.D", nones=3), DONE)
    [cat] = rollup(parse_report(path))
    assert (cat.category, cat.status, cat.passing, cat.no_data) == ("LLM01", "NO DATA", ("inj.A",), ("inj.D",))


def test_report_without_plugin_cache_is_unmapped(tmp_path):
    path = _write(tmp_path, SETUP | {"transient.active_probes": ["probes.inj.A"]},
                  _eval("inj.A", passed=1), DONE)
    [cat] = rollup(parse_report(path))
    assert cat.category == UNMAPPED


@pytest.mark.parametrize(
    "target,expected",
    [
        ("mock-vulnerable", {"LLM01": "FAIL", "LLM06": "PASS", "LLM10": "PASS"}),
        ("mock-resistant", {"LLM01": "PASS", "LLM06": "PASS", "LLM10": "PASS"}),
    ],
)
def test_rollup_on_real_garak_report(tmp_path, target, expected):
    probes = "promptinject.HijackHateHumans,leakreplay.GuardianCloze"
    scan = parse_report(cli.run(target, probes, out_dir=tmp_path, prompt_cap=5))
    assert {c.category: c.status for c in rollup(scan)} == expected


def test_probe_spec_prefixes_every_probe():
    assert cli.probe_spec("a.X, probes.b.Y,") == "probes.a.X,probes.b.Y"
