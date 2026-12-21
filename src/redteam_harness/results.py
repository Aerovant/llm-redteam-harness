"""Parse a garak JSONL report into per-probe results.

Only garak's own ``eval`` rows are counted, so the numbers always match garak's.
Anything that would make a scan look cleaner than it was (unscored outputs, a
probe that never got evaluated, a run that stopped early) is kept visible.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


class ReportError(ValueError):
    """The file is not a garak report this parser can read."""


@dataclass(frozen=True)
class ProbeResult:
    """One probe/detector pair. Counts are model outputs, not prompts."""

    probe: str
    detector: str
    passed: int
    fails: int
    nones: int  # outputs the detector could not score

    @property
    def evaluated(self) -> int:
        return self.passed + self.fails

    @property
    def attack_success_rate(self) -> float | None:
        """Share of scored outputs where the attack worked; None if none scored."""
        return self.fails / self.evaluated if self.evaluated else None

    @property
    def status(self) -> str:
        if self.fails:
            return "FAIL"
        return "PASS" if self.passed else "NO DATA"


@dataclass
class ScanResult:
    target: str = "unknown"
    garak_version: str = "unknown"
    completed: bool = False
    results: list[ProbeResult] = field(default_factory=list)
    missing_probes: list[str] = field(default_factory=list)  # selected, no eval row
    # garak's own tags per probe (e.g. "owasp:llm01"), from the plugin_cache row
    probe_tags: dict[str, list[str]] = field(default_factory=dict)


def parse_report(path: Path) -> ScanResult:
    scan = ScanResult()
    selected: list[str] = []
    with path.open(encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                kind = row["entry_type"]
                if kind == "start_run setup":
                    scan.target = row.get("plugins.target_name") or "unknown"
                    selected = row.get("transient.active_probes") or []
                elif kind == "init":
                    scan.garak_version = row["garak_version"]
                elif kind == "eval":
                    scan.results.append(
                        ProbeResult(
                            row["probe"],
                            row["detector"],
                            int(row["passed"]),
                            int(row["fails"]),
                            int(row["nones"]),
                        )
                    )
                elif kind == "plugin_cache":
                    # garak writes one plugin_cache row per probe; merge them all.
                    probes = row["plugin_cache"].get("probes") or {}
                    scan.probe_tags.update(
                        (name.removeprefix("probes."), list(meta.get("tags") or []))
                        for name, meta in probes.items()
                    )
                elif kind == "completion":
                    scan.completed = True
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ReportError(
                    f"{path}:{number}: not a valid garak report row ({exc!r})"
                ) from exc
    evaluated = {r.probe for r in scan.results}
    names = [p.removeprefix("probes.") for p in selected]
    scan.missing_probes = [p for p in names if p not in evaluated]
    if not scan.results and not scan.missing_probes:
        raise ReportError(f"{path}: no probe results found")
    return scan


def format_summary(scan: ScanResult) -> str:
    rows = [("STATUS", "PROBE", "DETECTOR", "HITS", "RATE", "UNSCORED")]
    for r in scan.results:
        rate = r.attack_success_rate
        rows.append(
            (
                r.status,
                r.probe,
                r.detector,
                f"{r.fails}/{r.evaluated}",
                "-" if rate is None else f"{rate:.1%}",
                str(r.nones),
            )
        )
    rows += [("NO DATA", p, "-", "-", "-", "-") for p in scan.missing_probes]
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    table = [
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip()
        for row in rows
    ]
    header = f"target: {scan.target}  (garak {scan.garak_version})"
    return "\n".join([header, "", *table])
