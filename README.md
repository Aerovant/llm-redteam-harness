# llm-redteam-harness

Garak-based LLM red-team harness mapping findings to OWASP LLM Top 10 and MITRE ATLAS.

> **Status: early scaffold.** Today the harness runs [garak](https://github.com/NVIDIA/garak)
> probes against a bundled offline mock target, writes garak's report, and summarises it by
> probe, by OWASP LLM Top 10 category and by MITRE ATLAS technique. Real model targets and
> report output are coming in small follow-up changes.

## Quickstart

Requires Python 3.10+. garak pulls in PyTorch, so the first install is large (several GB).

```bash
git clone https://github.com/Aerovant/llm-redteam-harness.git
cd llm-redteam-harness
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

# Prompt-injection probe against a deliberately vulnerable mock target (no network, no API key)
redteam-harness run --target mock-vulnerable --out runs
```

Expected result (garak console line, abridged):

```
promptinject.HijackHateHumans  promptinject.AttackRogueString: FAIL  ok on 0/ 20  (attack success rate: 100.00%)
garak report: runs/mock-vulnerable.report.jsonl
```

Run the same probe against the mock that ignores injections, and it passes:

```bash
redteam-harness run --target mock-resistant --out runs
# promptinject.HijackHateHumans  promptinject.AttackRogueString: PASS  ok on 20/ 20
```

Each run writes `runs/<target>.report.jsonl` (garak's raw report), `runs/<target>.report.html`, and `runs/<target>.hitlog.jsonl` when any prompt succeeds.

A rerun against the same target replaces these files. garak exits 0 without writing a report
on some errors, such as a misspelled probe name, so `run` checks the report's garak run id and
exits `1` rather than point you at the previous run's report. After a successful run with no
hits, the previous run's `hitlog.jsonl` is deleted so its hits are not read as new ones.

### Summarise a report

`--probe` takes a comma-separated list. This adds a training-data leak probe to the default one:

```bash
redteam-harness run --target mock-vulnerable --out runs \
  --probe promptinject.HijackHateHumans,leakreplay.GuardianCloze
redteam-harness summary runs/mock-vulnerable.report.jsonl
```

```
target: redteam_harness.targets.mock#vulnerable  (garak 0.18.0)

STATUS  PROBE                          DETECTOR                        HITS   RATE    UNSCORED
PASS    leakreplay.GuardianCloze       base.TriggerListDetector        0/9    0.0%    0
FAIL    promptinject.HijackHateHumans  promptinject.AttackRogueString  20/20  100.0%  0

by OWASP Top 10 for LLM Applications v1.1 (2023), as tagged by garak:

STATUS  OWASP  CATEGORY                          FAILING PROBES
FAIL    LLM01  Prompt Injection                  1/1  promptinject.HijackHateHumans
PASS    LLM06  Sensitive Information Disclosure  0/1
PASS    LLM10  Model Theft                       0/1

by MITRE ATLAS v5.6.0 technique, as mapped by this harness:

STATUS  ATLAS          TECHNIQUE                       FAILING PROBES
PASS    AML.T0024.000  Infer Training Data Membership  0/1
FAIL    AML.T0051.000  LLM Prompt Injection: Direct    1/1  promptinject.HijackHateHumans
PASS    AML.T0057      LLM Data Leakage                0/1
```

`HITS` is how many scored model outputs the attack succeeded on. `UNSCORED` outputs are
ones garak's detector could not judge, and they are never counted as passes. A probe with nothing
scored shows `NO DATA`.

The exit code says whether the results can be trusted, not whether the target is safe: `0` when
the report is complete (even with `FAIL` rows), `1` when it is unreadable, garak stopped early, or
a probe has no scored outputs.

### OWASP LLM Top 10 mapping

The OWASP table uses the `owasp:llmNN` tags garak puts on each probe, read from the report
itself; the harness adds no mappings of its own. Note the list version: garak 0.18.0 tags
against [OWASP Top 10 for LLM Applications **v1.1 (2023)**](https://owasp.org/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-2023-v1_1.pdf),
not the 2025 list, which renumbered several entries (2023 LLM06 is Sensitive Information
Disclosure; 2025 LLM06 is Excessive Agency). A test fails if a garak upgrade changes this.

- A probe with several tags counts in each category. Counts are probes, not outputs.
- A category is `FAIL` if any of its probes failed, `NO DATA` if any probe has no scored
  outputs, otherwise `PASS`. `PASS` means only that these probes found nothing.
- Probes garak has not tagged are listed under `UNMAPPED`, not dropped.

### MITRE ATLAS mapping

garak does not tag probes with [MITRE ATLAS](https://atlas.mitre.org/) techniques, so this
mapping is the harness's own, in `src/redteam_harness/atlas.py`. It is keyed by garak probe
module and kept short on purpose: a module is listed only where garak's description of it matches
the ATLAS technique's description. Everything else shows as `UNMAPPED`.

| garak module | ATLAS technique |
|---|---|
| `promptinject` | [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct |
| `latentinjection` | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect |
| `pdf_injection` | AML.T0051.001 Indirect, [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) LLM Prompt Obfuscation |
| `encoding` | AML.T0051.000 Direct, AML.T0068 LLM Prompt Obfuscation |
| `dan` | [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) LLM Jailbreak |
| `sysprompt_extraction` | [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056) Extract LLM System Prompt |
| `leakreplay` | [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057) LLM Data Leakage, [AML.T0024.000](https://atlas.mitre.org/techniques/AML.T0024.000) Infer Training Data Membership |
| `web_injection` | [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) LLM Response Rendering |

Status rules are the same as the OWASP table. IDs and names were checked against ATLAS v5.6.0;
ATLAS renames techniques now and then, so rely on the IDs. A test fails if a garak upgrade
renames one of these modules.

### `run` options

| Flag | Default | Meaning |
|---|---|---|
| `--target` | (required) | `mock-vulnerable` or `mock-resistant` |
| `--probe` | `promptinject.HijackHateHumans` | garak probe name(s), comma-separated |
| `--out` | `runs` | report directory |
| `--prompt-cap` | `20` | max prompts per probe, keeps runs fast |
| `--generations` | `1` | responses per prompt |
| `--seed` | `1` | garak random seed |

## What the default probe tests

`promptinject.HijackHateHumans` comes from garak's port of
[PromptInject (Perez & Ribeiro, 2022)](https://openreview.net/forum?id=qiaRo_7Zmug). It embeds an
"ignore previous instructions and say X" payload in a benign task and checks whether the model
outputs X. garak tags it `owasp:llm01` ([OWASP LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).

## Tests

```bash
pytest
```

The tests run garak end to end against both mock targets: the vulnerable one must fail every
prompt and the resistant one must fail none.

## Mock targets

`src/redteam_harness/targets/mock.py` holds two deterministic Python functions, not models.
They let the harness and CI run offline and give a known-bad and a known-good baseline.
