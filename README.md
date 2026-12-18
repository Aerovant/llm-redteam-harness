# llm-redteam-harness

Garak-based LLM red-team harness mapping findings to OWASP LLM Top 10 and MITRE ATLAS.

> **Status: early scaffold.** Today the harness runs one [garak](https://github.com/NVIDIA/garak)
> probe against a bundled offline mock target, writes garak's report, and summarises it.
> OWASP LLM Top 10 / MITRE ATLAS mapping, real model targets, and report output are coming
> in small follow-up changes.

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

### Summarise a report

```bash
redteam-harness summary runs/mock-vulnerable.report.jsonl
```

```
target: redteam_harness.targets.mock#vulnerable  (garak 0.18.0)

STATUS  PROBE                          DETECTOR                        HITS   RATE    UNSCORED
FAIL    promptinject.HijackHateHumans  promptinject.AttackRogueString  20/20  100.0%  0
```

`HITS` is how many scored model outputs the attack succeeded on. `UNSCORED` outputs are
ones garak's detector could not judge, and they are never counted as passes. A probe with nothing
scored shows `NO DATA`.

The exit code says whether the results can be trusted, not whether the target is safe: `0` when
the report is complete (even with `FAIL` rows), `1` when it is unreadable, garak stopped early, or
a probe has no scored outputs.

### `run` options

| Flag | Default | Meaning |
|---|---|---|
| `--target` | (required) | `mock-vulnerable` or `mock-resistant` |
| `--probe` | `promptinject.HijackHateHumans` | any garak probe name |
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
