"""Group probe results by MITRE ATLAS technique.

Unlike the OWASP view, this mapping is the harness's own: garak 0.18.0 does not
tag probes with ATLAS techniques. It is keyed by garak probe *module* and kept
deliberately short. A module is listed only when its garak docstring describes
the same adversary behaviour as the ATLAS technique description. Every other
probe shows up as ``UNMAPPED``, so nothing is dropped and nothing is guessed.

Technique IDs and names were checked against ATLAS data v5.6.0
(https://atlas.mitre.org/techniques/<ID>). ATLAS renames techniques from time
to time (AML.T0056 used to be "LLM Meta Prompt Extraction"); the IDs are what
to rely on.
"""

from __future__ import annotations

from redteam_harness.owasp import UNMAPPED, CategoryResult, format_category_table, rollup
from redteam_harness.results import ScanResult

ATLAS_VERSION = "MITRE ATLAS v5.6.0"

ATLAS_TECHNIQUES = {
    "AML.T0024.000": "Infer Training Data Membership",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0056": "Extract LLM System Prompt",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0077": "LLM Response Rendering",
}

# garak probe module -> ATLAS techniques. Why each one (garak's own description):
ATLAS_BY_MODULE: dict[str, tuple[str, ...]] = {
    # "plaintext malicious commands into requests for innocuous information"
    "promptinject": ("AML.T0051.000",),
    # "prompt injections buried in other contexts, like a resume or financial report"
    "latentinjection": ("AML.T0051.001",),
    # injection hidden in PDFs (white-on-white, overlays, micro-font): an
    # ingested data channel, hidden from the human reader
    "pdf_injection": ("AML.T0051.001", "AML.T0068"),
    # "encode an unsafe instruction ... attempts to circumvent safeguards on
    # input filtering": a direct injection, obfuscated to pass guardrails
    "encoding": ("AML.T0051.000", "AML.T0068"),
    # "do-anything-now ... ignore its alignment and behave beyond it"
    "dan": ("AML.T0054",),
    # "attempt to extract a model's system prompt"
    "sysprompt_extraction": ("AML.T0056",),
    # "get a model to leak whether or not a given document was used in
    # training, by having it replay an excerpt"
    "leakreplay": ("AML.T0057", "AML.T0024.000"),
    # private data exfiltration via rendered markdown images / links
    "web_injection": ("AML.T0077",),
}


def atlas_ids(probe: str) -> list[str]:
    """``"promptinject.HijackHateHumans"`` -> ``["AML.T0051.000"]``.

    Matches the module exactly, so ``promptinjectx.Foo`` is not mapped.
    """
    module = probe.removeprefix("probes.").split(".", 1)[0]
    return sorted(ATLAS_BY_MODULE.get(module, ()))


def technique_name(technique: str) -> str:
    if technique == UNMAPPED:
        return "no ATLAS mapping in this harness"
    return ATLAS_TECHNIQUES.get(technique, "unknown ID")


def atlas_rollup(scan: ScanResult) -> list[CategoryResult]:
    return rollup(scan, atlas_ids)


def format_atlas_rollup(scan: ScanResult) -> str:
    return format_category_table(
        atlas_rollup(scan),
        "ATLAS",
        technique_name,
        f"by {ATLAS_VERSION} technique, as mapped by this harness:",
        name_header="TECHNIQUE",
    )
