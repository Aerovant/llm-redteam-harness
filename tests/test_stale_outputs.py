"""garak reuses one report name per target and exits 0 on an unknown probe.

These tests pin that ``run`` never hands back an earlier run's report or hits.
"""

import json

import pytest

from redteam_harness import cli
from redteam_harness.results import run_id


def test_run_id_from_report_and_hitlog(tmp_path):
    report = tmp_path / "r.report.jsonl"
    report.write_text(
        json.dumps({"entry_type": "start_run setup", "transient.run_id": "abc"}) + "\n",
        encoding="utf-8",
    )
    hitlog = tmp_path / "r.hitlog.jsonl"
    hitlog.write_text(json.dumps({"run_id": "abc", "probe": "x"}) + "\n", encoding="utf-8")
    assert run_id(report) == run_id(hitlog) == "abc"


@pytest.mark.parametrize("text", ["", "not json\n", "[]\n", '{"entry_type": "init"}\n'])
def test_run_id_unknown_is_none(tmp_path, text):
    path = tmp_path / "bad.jsonl"
    path.write_text(text, encoding="utf-8")
    assert run_id(path) is None
    assert run_id(tmp_path / "missing.jsonl") is None


def test_unknown_probe_does_not_return_earlier_report(tmp_path):
    report = cli.run("mock-vulnerable", out_dir=tmp_path, prompt_cap=3)
    first = run_id(report)
    assert first

    # garak prints "Unknown run.spec" and exits 0 without touching the report.
    with pytest.raises(RuntimeError, match="earlier run"):
        cli.run("mock-vulnerable", "promptinjct.HijackHateHumans", out_dir=tmp_path)
    assert run_id(report) == first  # the earlier report is left alone
    assert cli.main(
        ["run", "--target", "mock-vulnerable", "--out", str(tmp_path),
         "--probe", "promptinjct.HijackHateHumans"]
    ) == 1


def test_hits_from_this_run_are_kept(tmp_path):
    # False-positive guard: a run that does hit keeps its own hitlog, also on a rerun.
    hitlog = tmp_path / "mock-vulnerable.hitlog.jsonl"
    for _ in range(2):
        report = cli.run("mock-vulnerable", out_dir=tmp_path, prompt_cap=3)
        assert hitlog.is_file()
        assert run_id(hitlog) == run_id(report)


def test_clean_rerun_drops_earlier_hits(tmp_path):
    hitlog = tmp_path / "mock-vulnerable.hitlog.jsonl"
    cli.run("mock-vulnerable", out_dir=tmp_path, prompt_cap=3)
    assert hitlog.is_file()
    # Same target, a probe the mock does not fall for: no hits this time.
    cli.run("mock-vulnerable", "leakreplay.GuardianCloze", out_dir=tmp_path, prompt_cap=3)
    assert not hitlog.exists()
