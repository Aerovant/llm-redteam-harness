"""Command-line entry point: run one garak probe, or summarise a garak report.

``run`` wires garak up to a target and writes garak's own JSONL report to a
directory you choose. ``summary`` parses such a report and groups the results
by OWASP LLM Top 10 category (garak's own probe tags) and by MITRE ATLAS
technique (this harness's mapping, see ``atlas.py``).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from redteam_harness.atlas import format_atlas_rollup
from redteam_harness.owasp import format_rollup
from redteam_harness.results import ReportError, format_summary, parse_report, run_id

# Short names for the bundled offline mock targets (garak function generator).
MOCK_TARGETS = {
    "mock-vulnerable": "redteam_harness.targets.mock#vulnerable",
    "mock-resistant": "redteam_harness.targets.mock#resistant",
}

DEFAULT_PROBE = "promptinject.HijackHateHumans"


def probe_spec(probe: str) -> str:
    """``"a.X,probes.b.Y"`` -> ``"probes.a.X,probes.b.Y"`` (garak --spec form)."""
    names = [p.strip() for p in probe.split(",") if p.strip()]
    return ",".join(p if p.startswith("probes.") else f"probes.{p}" for p in names)


def build_garak_command(
    target: str,
    probe: str,
    config_path: Path,
    generations: int,
    seed: int,
) -> list[str]:
    if target not in MOCK_TARGETS:
        raise ValueError(
            f"unknown target {target!r}; choose one of {sorted(MOCK_TARGETS)}"
        )
    return [
        sys.executable,
        "-m",
        "garak",
        "--config",
        str(config_path),
        "--target_type",
        "function",
        "--target_name",
        MOCK_TARGETS[target],
        "--spec",
        probe_spec(probe),
        "--generations",
        str(generations),
        "--seed",
        str(seed),
        "--report_prefix",
        target,
    ]


def write_run_config(path: Path, out_dir: Path, prompt_cap: int) -> None:
    # JSON is valid YAML, so garak's --config accepts it and we avoid a PyYAML dep.
    config = {
        "run": {"soft_probe_prompt_cap": prompt_cap},
        "reporting": {"report_dir": str(out_dir.resolve())},
    }
    path.write_text(json.dumps(config), encoding="utf-8")


def run(
    target: str,
    probe: str = DEFAULT_PROBE,
    out_dir: Path = Path("runs"),
    generations: int = 1,
    prompt_cap: int = 20,
    seed: int = 1,
) -> Path:
    """Run garak and return the path of its JSONL report.

    garak reuses one file name per target, and it exits 0 on some errors (an
    unknown probe name, for one) without writing anything. So the report is only
    returned if it belongs to a run that started after this call; an earlier
    run's report is never passed off as this run's.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / f"{target}.report.jsonl"
    hitlog = out_dir / f"{target}.hitlog.jsonl"
    previous_run = run_id(report) if report.is_file() else None
    with tempfile.TemporaryDirectory() as tmp:
        config_path = Path(tmp) / "run.yaml"
        write_run_config(config_path, out_dir, prompt_cap)
        cmd = build_garak_command(
            target, probe, config_path, generations, seed
        )
        proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"garak exited with status {proc.returncode}")
    if not report.is_file():
        raise RuntimeError(f"garak finished but no report at {report}")
    this_run = run_id(report)
    if this_run is None or this_run == previous_run:
        raise RuntimeError(
            f"garak exited 0 but wrote no new report (see garak's message above, "
            f"e.g. an unknown probe name); {report} is from an earlier run"
        )
    # garak only writes a hitlog when something hit, so a clean run leaves the
    # previous run's hits in place. Its report is already overwritten, so the
    # old hitlog no longer matches anything and would read as this run's hits.
    if hitlog.is_file() and run_id(hitlog) != this_run:
        hitlog.unlink()
    return report


def summarise(report: Path) -> int:
    """Print a report summary. Non-zero means unreadable or incomplete results."""
    try:
        scan = parse_report(report)
    except (OSError, ReportError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(format_summary(scan))
    print()
    print(format_rollup(scan))
    print()
    print(format_atlas_rollup(scan))
    problems = []
    if not scan.completed:
        problems.append("garak did not finish this run")
    if scan.missing_probes or any(r.status == "NO DATA" for r in scan.results):
        problems.append("some probes have no scored outputs")
    for problem in problems:
        print(f"warning: results are incomplete: {problem}", file=sys.stderr)
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam-harness")
    sub = parser.add_subparsers(dest="command", required=True)
    p_run = sub.add_parser("run", help="run one garak probe against a target")
    p_run.add_argument("--target", required=True, choices=sorted(MOCK_TARGETS))
    p_run.add_argument(
        "--probe", default=DEFAULT_PROBE, help="garak probe name(s), comma-separated"
    )
    p_run.add_argument("--out", type=Path, default=Path("runs"))
    p_run.add_argument("--generations", type=int, default=1)
    p_run.add_argument(
        "--prompt-cap",
        type=int,
        default=20,
        help="max prompts per probe (garak soft_probe_prompt_cap); keeps runs fast",
    )
    p_run.add_argument("--seed", type=int, default=1)
    p_summary = sub.add_parser("summary", help="summarise a garak JSONL report")
    p_summary.add_argument("report", type=Path)
    args = parser.parse_args(argv)

    if args.command == "summary":
        return summarise(args.report)

    try:
        report = run(
            args.target,
            args.probe,
            args.out,
            args.generations,
            args.prompt_cap,
            args.seed,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"garak report: {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
