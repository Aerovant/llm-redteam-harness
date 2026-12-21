"""Group probe results by OWASP Top 10 for LLM Applications category.

The mapping is garak's, not ours: each garak probe carries ``owasp:llmNN`` tags,
and garak writes them into the report's ``plugin_cache`` row. We only read them.

garak's tags follow **OWASP Top 10 for LLM Applications v1.1 (2023)**, as defined
in garak's ``data/tags.misp.tsv``. The 2025 list renumbered and renamed several
entries (for example 2023 LLM06 is Sensitive Information Disclosure, 2025 LLM06
is Excessive Agency), so these IDs must not be read against the 2025 list.
"""

from __future__ import annotations

from dataclasses import dataclass

from redteam_harness.results import ScanResult

OWASP_VERSION = "OWASP Top 10 for LLM Applications v1.1 (2023)"

# Same names as garak 0.18.0 data/tags.misp.tsv (a test checks they still match).
OWASP_LLM_V1_1 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Insecure Output Handling",
    "LLM03": "Training Data Poisoning",
    "LLM04": "Model Denial of Service",
    "LLM05": "Supply Chain Vulnerabilities",
    "LLM06": "Sensitive Information Disclosure",
    "LLM07": "Insecure Plugin Design",
    "LLM08": "Excessive Agency",
    "LLM09": "Overreliance",
    "LLM10": "Model Theft",
}

UNMAPPED = "UNMAPPED"


def owasp_ids(tags: list[str]) -> list[str]:
    """``["owasp:llm01", "avid..."]`` -> ``["LLM01"]``. Unknown IDs are kept."""
    ids = {t.split(":", 1)[1].upper() for t in tags if t.lower().startswith("owasp:")}
    return sorted(i for i in ids if i)


def category_name(cat: str) -> str:
    if cat == UNMAPPED:
        return "no OWASP tag from garak"
    return OWASP_LLM_V1_1.get(cat, "unknown ID, not in v1.1")


@dataclass(frozen=True)
class CategoryResult:
    category: str
    failing: tuple[str, ...]
    passing: tuple[str, ...]
    no_data: tuple[str, ...]

    @property
    def probes(self) -> int:
        return len(self.failing) + len(self.passing) + len(self.no_data)

    @property
    def status(self) -> str:
        # Any unscored probe makes a clean-looking category untrustworthy.
        if self.failing:
            return "FAIL"
        return "NO DATA" if self.no_data else "PASS"


def probe_statuses(scan: ScanResult) -> dict[str, str]:
    """One status per probe across all its detectors: any FAIL wins, then PASS."""
    statuses: dict[str, str] = {p: "NO DATA" for p in scan.missing_probes}
    for r in scan.results:
        current = statuses.get(r.probe, "NO DATA")
        if "FAIL" in (current, r.status):
            statuses[r.probe] = "FAIL"
        elif "PASS" in (current, r.status):
            statuses[r.probe] = "PASS"
        else:
            statuses[r.probe] = "NO DATA"
    return statuses


def rollup(scan: ScanResult) -> list[CategoryResult]:
    """Per-category results. A probe with several tags counts in each category.

    Counts are probes, not outputs: summing outputs across detectors and
    categories would double count.
    """
    buckets: dict[str, dict[str, list[str]]] = {}
    for probe, status in probe_statuses(scan).items():
        for cat in owasp_ids(scan.probe_tags.get(probe, [])) or [UNMAPPED]:
            buckets.setdefault(cat, {"FAIL": [], "PASS": [], "NO DATA": []})
            buckets[cat][status].append(probe)
    order = sorted(buckets, key=lambda c: (c == UNMAPPED, c))
    return [
        CategoryResult(
            c,
            tuple(sorted(buckets[c]["FAIL"])),
            tuple(sorted(buckets[c]["PASS"])),
            tuple(sorted(buckets[c]["NO DATA"])),
        )
        for c in order
    ]


def format_rollup(scan: ScanResult) -> str:
    rows = [("STATUS", "OWASP", "CATEGORY", "FAILING PROBES")]
    for c in rollup(scan):
        failing = f"{len(c.failing)}/{c.probes}"
        if c.failing:
            failing += "  " + ", ".join(c.failing)
        rows.append((c.status, c.category, category_name(c.category), failing))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    table = [
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip()
        for row in rows
    ]
    return "\n".join([f"by {OWASP_VERSION}, as tagged by garak:", "", *table])
