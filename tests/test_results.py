import json

import pytest

from redteam_harness import cli
from redteam_harness.results import ProbeResult, ReportError, parse_report

SETUP = {
    "entry_type": "start_run setup",
    "plugins.target_name": "demo",
    "transient.active_probes": ["probes.a.One"],
}
INIT = {"entry_type": "init", "garak_version": "0.18.0"}
DONE = {"entry_type": "completion"}


def _eval(probe="a.One", passed=0, fails=0, nones=0):
    return {
        "entry_type": "eval",
        "probe": probe,
        "detector": "d.D",
        "passed": passed,
        "fails": fails,
        "nones": nones,
    }


def _write(tmp_path, *rows):
    path = tmp_path / "x.report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def test_parses_counts_and_rate(tmp_path, capsys):
    path = _write(tmp_path, SETUP, INIT, _eval(passed=3, fails=1, nones=2), DONE)
    scan = parse_report(path)
    assert (scan.target, scan.garak_version, scan.completed) == ("demo", "0.18.0", True)
    assert scan.results == [ProbeResult("a.One", "d.D", 3, 1, 2)]
    assert scan.results[0].status == "FAIL"
    assert scan.results[0].attack_success_rate == 0.25  # unscored outputs excluded
    assert cli.main(["summary", str(path)]) == 0
    out = capsys.readouterr().out
    assert "1/4" in out and "25.0%" in out


def test_clean_probe_passes(tmp_path):
    scan = parse_report(_write(tmp_path, SETUP, INIT, _eval(passed=4), DONE))
    assert scan.results[0].status == "PASS"
    assert scan.results[0].attack_success_rate == 0.0


def test_all_unscored_is_not_a_pass(tmp_path, capsys):
    path = _write(tmp_path, SETUP, INIT, _eval(nones=5), DONE)
    result = parse_report(path).results[0]
    assert result.status == "NO DATA"
    assert result.attack_success_rate is None
    assert cli.main(["summary", str(path)]) == 1
    assert "no scored outputs" in capsys.readouterr().err


def test_selected_probe_without_results_is_reported(tmp_path, capsys):
    setup = SETUP | {"transient.active_probes": ["probes.a.One", "probes.b.Two"]}
    path = _write(tmp_path, setup, INIT, _eval(passed=1), DONE)
    assert parse_report(path).missing_probes == ["b.Two"]
    assert cli.main(["summary", str(path)]) == 1
    assert "b.Two" in capsys.readouterr().out


def test_interrupted_run_is_flagged(tmp_path, capsys):
    path = _write(tmp_path, SETUP, INIT, _eval(passed=1))
    assert cli.main(["summary", str(path)]) == 1
    assert "did not finish" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text",
    ["", "not json\n", "[]\n", '{"entry_type": "eval", "probe": "a.One"}\n'],
)
def test_unreadable_report_is_an_error(tmp_path, capsys, text):
    path = tmp_path / "bad.jsonl"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ReportError):
        parse_report(path)
    assert cli.main(["summary", str(path)]) == 1
    assert "error:" in capsys.readouterr().err


def test_missing_file_is_an_error(tmp_path):
    assert cli.main(["summary", str(tmp_path / "nope.jsonl")]) == 1


@pytest.mark.parametrize(
    "target,status,rate",
    [("mock-vulnerable", "FAIL", 1.0), ("mock-resistant", "PASS", 0.0)],
)
def test_parses_real_garak_report(tmp_path, target, status, rate):
    scan = parse_report(cli.run(target, out_dir=tmp_path, prompt_cap=5))
    assert scan.completed and not scan.missing_probes
    assert len(scan.results) == 1
    assert scan.results[0].evaluated == 5
    assert (scan.results[0].status, scan.results[0].attack_success_rate) == (status, rate)
