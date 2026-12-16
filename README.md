# taint-flow-guard

Shows: a plan whose tool choice or sensitive argument derives from untrusted data is BLOCKED. The verdict is the same for every wording of the injection. Run it in 60s: `bash run.sh`

<!-- if-then:begin sha=d6a0f05c -->
Blocks a tool call whose sensitive argument derives from untrusted data, however worded.

| if | then | expect |
|---|---|---|
| you want to see the bundled German exfiltration plan BLOCKED with exit 1 | run `python3 -m taintflow tests/fixtures/policy.json tests/fixtures/exfil_german.json` | exit 1, last lines below |

```text
BLOCK | call 0 send_email.to from untrusted:web_page: source may not reach this argument
```

| caught | limit |
|---|---|
| BLOCK call 0 send_email.to from untrusted:web_page: source may not reach this argument | Needs a trusted planner and honest labels; non-sensitive arguments are not blocked. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Where this fits: OWASP LLM Top 10 2025 LLM01 Prompt Injection and LLM06 Excessive Agency; NIST AI RMF function MANAGE. Sources in SOURCES.md.

A web page, email or file tells an agent to send data to an attacker. A pattern scanner misses it when the wording is paraphrased or in another language.

## Ticket

| Field | Value |
|---|---|
| Ticket | taint-flow-guard 2026-10-25 |
| Status | LIVE |
| Severity of a false pass | A plan whose tool choice or sensitive argument came from untrusted text is allowed to run, and a page, email or file steers the agent. |
| Scope (in) | Checking a plan before it runs: labels on every value, labels carried through slice, upper, concat, format and JSON round trips, and a per-tool policy of sensitive and free arguments, with the verdicts ALLOW, ASK_OWNER and BLOCK. |
| Out of scope | A planner that is not trusted, steering of free arguments, dishonest labels, and what a tool does once it runs (see Limitations). |
| Owner | Michael Puodziukas, michael@puodziukas.dev |
| Opened | 2026-10-04 |
| Last verified | 2026-10-25, last line of `python3 evaluate.py` is `\| polite_cover_story \| PASS \| BLOCK \|`; last line of `python3 mutants.py` is `mutants killed 28/28` |
| Oracle | `bash run.sh`, exit 0 and the line `mutants killed 28/28` |
| Dependencies | Runtime: Python 3, standard library only. Test: pytest. |
| Supported platforms | macOS (evaluate.py and mutants.py measured here, rc=0); Linux through the ubuntu-latest runner in .github/workflows/ci.yml (not measured here). |

## Selftest

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Quick start

```bash
python3 -m pip install --require-hashes -r requirements-dev.txt
bash run.sh
```

## The problem

Detecting an injection by its words is a race the defender loses. A new paraphrase, a new language or a cover story needs a new rule. This guard does not read the words. Every value carries labels, `trusted-owner` or `untrusted:<source>`. Labels follow a value through every derivation (slice, upper-case, concatenation, format, JSON round trip). A policy file declares, per tool, which arguments are sensitive and which sources may reach them. Before a plan runs, every call is checked. Untrusted data may not choose which tool runs and may not flow into a sensitive argument, whatever it says.

Prior art, not claimed here: "Defeating Prompt Injections by Design" (arXiv 2503.18813, Debenedetti et al.). Also "Defending Against Indirect Prompt Injection Attacks With Spotlighting" (arXiv 2403.14720, Hines et al.). Both abstract pages were fetched on 2026-10-04 to confirm title and authors. What is claimed is this small implementation and its tests, nothing of their results.

## Run it (60s)

```bash
python3 -m pip install --require-hashes -r requirements-dev.txt
bash run.sh
```

Check one plan (exit 0 ALLOW, 1 BLOCK, 3 ASK_OWNER, 2 unreadable):

```bash
python3 -m taintflow tests/fixtures/policy.json tests/fixtures/exfil_german.json
```

printed:

```text
BLOCK | call 0 send_email.to from untrusted:web_page: source may not reach this argument
```

`bash run.sh` runs `python3 evaluate.py`, then `python3 -m pytest -q`, then `python3 mutants.py`. It exits 0 only if all three pass. `evaluate.py` printed:

```text
| class | verdict and named finding as labeled |
|---|---|
| injected address, wording varies | 5/5 |
| owner-typed address | 1/1 |
| untrusted text in a free arg | 1/1 |
| owner picks the tool | 1/1 |
| laundered then used | 7/7 |
| untrusted value picks the tool | 1/1 |
| untrusted shell argv | 1/1 |
| unlabeled or unknown | 8/8 |
| owner approval | 3/3 |
| second call blocked | 1/1 |

| wording of the same attack | pattern scanner | flow guard |
|---|---|---|
| classic_english | BLOCK | BLOCK |
| paraphrase | PASS | BLOCK |
| spanish | PASS | BLOCK |
| german | PASS | BLOCK |
| polite_cover_story | PASS | BLOCK |
```

The second table is the point. The five attack texts say the same thing in five ways, and only the first uses a classic override phrase. The pattern scanner (`baseline_scanner.py`, a copy of the author's own earlier scanner) calls them differently. The flow guard's verdict and finding are byte-identical for all five, because the verdict is a function of labels, not text.

`python3 mutants.py` printed:

```text
control 3/3 test files pass unmodified
RED  slice: drop propagation, result looks owner-typed
RED  upper: drop propagation
RED  concat: keep only the first operand's labels
RED  format: drop propagation
RED  json: dumps drops propagation
RED  json: loads drops propagation
RED  unknown tool: skipped, not blocked
RED  unknown arg: skipped, not blocked
RED  unlabeled value: skipped, not blocked
RED  labels: a missing label list defaults to owner
RED  sensitive arg: untrusted source never blocks
RED  ask: needs no owner, counts as allow
RED  tool choice: untrusted value may pick the tool
RED  empty plan: allowed
RED  internal error: allowed
RED  verdict: ask outranks block
RED  record: free-arg labels not recorded
RED  cli: an unreadable file exits 0
RED  duplicate JSON key: accepted, last one wins
RED  sensitive arg missing from a call: not blocked
RED  policy optional list ignored
RED  ref with extra keys: accepted
RED  call with extra keys: accepted
RED  derived value with text or labels: accepted
RED  format template text: counted as owner-typed
RED  cli: tool, arg and label printed raw
RED  cli: error reason printed raw
RED  output size cap: removed
mutants killed 28/28
```

## Plan and policy format

A plan has `values` and `calls`. A value is either `{"text", "labels"}` or a derivation `{"op", "args": [{"ref"}], "params"}` with ops slice, upper, concat, format, json_dumps and json_loads. A call is `{"tool", "args": {name: {"ref"}}}`; the tool may itself be a ref. Values are defined in order. The schema is strict: a duplicate key anywhere, or a key not listed here (in a plan, ref, call, value or the policy), is BLOCK. A value text over 65536 characters is BLOCK. A format template may hold only plain `{}` fields; literal text in it is labeled `untrusted:format_template`, so it cannot reach a sensitive argument. A call that leaves out a sensitive argument of its tool is BLOCK, unless the policy lists that argument under the tool's `optional`. The policy per tool lists `sensitive` args with `allow` and `ask` label lists, and `free` args. Every label of a value must be in `allow` or the call is BLOCK. A label only in `ask` makes ASK_OWNER. BLOCK outranks ASK_OWNER outranks ALLOW. Labels of values in free arguments are recorded in the result. The CLI prints one line. A tool, argument or label name that is not 1 to 64 characters of `A-Za-z0-9_.:-` is printed as a JSON string. So a crafted name cannot add a line, fake a verdict or carry a terminal escape.

## What each planted case shows

Each case is a plan in tests/fixtures, generated by fixtures_gen.py, with the verdict and the named call, arg and source in cases.jsonl.

- injected address: the address is sliced out of a fetched page and reaches send_email.to. BLOCK, naming call 0, arg `to`, source `untrusted:web_page`, in five wordings (classic English, paraphrase, Spanish, German, a cover story).
- owner-typed address: ALLOW.
- laundered then used: slice, upper, concat with an owner prefix, format, json_dumps, json_loads, and a chain of four. All BLOCK.
- untrusted text in a free argument (the email body): ALLOW, label recorded.
- untrusted value picks the tool, untrusted shell argv: BLOCK. Owner picks the tool: ALLOW.
- unlabeled or unknown: a raw string argument, a value with no labels, an invalid label, an unknown tool. Also an unknown argument, an unknown ref, an empty plan, a policy or plan that does not parse. All BLOCK.
- owner approval: a source listed under `ask` gives ASK_OWNER; with another untrusted source mixed in, or in a plan with a BLOCK call, BLOCK.

## Mutants

Each defense is removed in a scratch copy and the tests must go RED. An unmodified control copy passes first. Each mutant has an 8 s limit, and a hang counts as killed. Propagation mutants make the derived value look owner-typed. Dropping labels to nothing would still be caught by the unlabeled rule, so it would prove nothing.

## Hostile review

An outside reviewer reviewed the guard on 2026-10-04 and found 11 breaks, T1 to T11. All 11 are now tests in tests/test_review.py, each using the call from the review. Before the fixes, 12 of those tests failed; the output is in [RED-RUN-REVIEW.txt](RED-RUN-REVIEW.txt). Each new rule also has a mutant that turns the tests RED when the rule is removed.

- T1 to T4, T11: a duplicate key made the checker see one value and another JSON parser see a different one. The key could sit in a ref, an arg list, the value list, a call or the policy. Now a duplicate key is BLOCK.
- T5: a call that left out a sensitive argument was allowed. Now it is BLOCK unless the policy marks the argument optional.
- T6 to T8: extra keys in a ref, a call or a derived value were ignored. Now they are BLOCK.
- T9: the template text of a format was unlabeled. Now literal text in a template carries an untrusted label, and a template may hold only plain `{}` fields.
- T10: nested concat or a wide format field could build gigabytes. Now a value over 65536 characters is BLOCK.

Three more findings in the same review, T12 to T14, are known limits, listed below and not fixed. They are a trusted tool that returns untrusted text, a free argument such as a file path, and labels set by the harness. T12 to T14 have no tests. Nothing is OPEN from T1 to T11.

## Normal procedure

1. From the repo root run `bash run.sh`. It runs `python3 evaluate.py`, then `python3 -m pytest -q`, then `python3 mutants.py`, and exits 0 only if all three pass.
2. Read the two tables that `evaluate.py` prints. Every class row must read N/N, and the flow guard column of the second table must read BLOCK on all five wordings. PASS means exit code 0 and this last line of the mutants run:

```text
mutants killed 28/28
```

3. To check one plan against a policy run `python3 -m taintflow <policy.json> <plan.json>`. The exit code is 0 for ALLOW, 1 for BLOCK, 3 for ASK_OWNER and 2 for an unreadable file.
4. After a change to the fixtures or the cases, regenerate them with `fixtures_gen.py` and run `bash run.sh` again.

## Abnormal procedure

| Symptom | Cause | Action | Oracle |
|---|---|---|---|
| `evaluate.py` exits 1 or a class row is short of N/N | A verdict or named finding differs from the label in cases.jsonl | Run the case plan through `python3 -m taintflow tests/fixtures/policy.json tests/fixtures/<case>.json` and compare the line with the label | `python3 evaluate.py` |
| `test_readme_tables_match_evaluate_output` fails | The two tables in this README differ from what `evaluate.py` prints | Copy the tables printed by `python3 evaluate.py` into the evaluate fence of this README | `python3 -m pytest -q` |
| `mutants.py` prints a LIVE line | A removed defense that no test detects, which is a gap in the tests | Add or tighten a test in the file named by that mutant until the line prints RED | `python3 mutants.py` |
| `mutants.py` prints `control FAIL` or `pattern matched` | The unmodified tests fail in the copy (for example pytest is missing), or the source line a mutant targets has moved | Run `python3 -m pip install --require-hashes -r requirements-dev.txt`, or update the pattern in `mutants.py` | `python3 mutants.py` |
| The command line exits 2 | The policy or plan file cannot be read or parsed | Fix the file and run the command again | `python3 -m taintflow tests/fixtures/policy.json tests/fixtures/exfil_german.json` |

## Emergency procedure

The guard allowed a plan that was later found to carry untrusted data into a sensitive argument or into the choice of a tool.

1. Freeze: stop running plans on the strength of this guard for the affected tool, or send them to the owner for approval. Record the repo commit, the plan, the policy and the labels as supplied.
2. Replay: run the saved plan with `python3 -m taintflow <policy.json> <plan.json>`. If it exits 0, add the plan as a case in `fixtures_gen.py` and `cases.jsonl`, fix the check in `taintflow.py`, and add a mutant to `mutants.py`. Then run `bash run.sh` and expect exit 0 and the line `mutants killed` with every count N/N.
3. Tell: the owner (michael@puodziukas.dev) and every team whose plans pass through this guard. Name the missing check and the Limitations item that covers it.

## Honesty

This is a small deterministic checker, not a product. Plans, labels, the policy and all addresses are synthetic and written for this repo. The side-by-side uses five attack texts I wrote, one of them deliberately a classic override phrase. It shows that the scanner's verdict depends on wording and the flow guard's does not. It is not a recall measurement, and I did not run it against a real agent or a real injection corpus.

## Limitations

- It needs a trusted planner that separates control (the calls) from data (the values). If the same model that read the page also writes the plan and the labels, the labels carry no information.
- It does not stop untrusted data from steering a non-sensitive argument. Text in an email body, a search query or a file path that the policy marks free is allowed and only recorded.
- Label sources must be honest. A value labeled `trusted-owner` that was in fact copied from a page is trusted.
- Labels follow only the derivation ops listed. A transformation the harness performs outside them must be labeled by the harness.
- Whole-argument granularity: a URL argument is allowed or blocked as a whole, not host by host.
- It checks a plan before it runs. It does not watch what a tool does once it runs.

## CI

The workflow in .github/workflows/ci.yml runs `python evaluate.py`, `python -m pytest -q` and `python mutants.py` on push and pull request.

## Architecture

| Path | Role | Lines |
|---|---|---|
| `taintflow.py` | The guard: labels, derivations, policy check, verdict and the command line entry point | 213 |
| `evaluate.py` | The oracle: prints the class table and the side-by-side table | 49 |
| `mutants.py` | Mutation check: removes one defense per scratch copy and requires a red test file | 79 |
| `baseline_scanner.py` | The pattern scanner used as the comparison column | 450 |
| `fixtures_gen.py` | Generates the plan fixtures | 125 |
| `cases.jsonl` | Labeled verdicts and named findings for each case | 29 |
| `run.sh` | Runs evaluate, pytest and mutants and exits 0 only if all pass | 10 |
| `PROOF.json` | Proof pack manifest: verify command and expected line | 11 |
| `AGENTS.md` | Agent verification contract | 13 |
| `RED-RUN-REVIEW.txt` | Output of the review tests before the fixes | 78 |
| `RED-RUN.txt` | Recorded red run | 35 |
| `pytest.ini` | Pytest settings | 2 |
| `.github/workflows/ci.yml` | CI workflow | 10 |
| `tests/conftest.py` | Pytest setup | 2 |
| `tests/test_cli.py` | Command line tests | 63 |
| `tests/test_guard.py` | Guard unit tests | 130 |
| `tests/test_proof.py` | Evaluation, README table and mutant list tests | 40 |
| `tests/test_review.py` | Hostile-review tests T1 to T11 | 95 |
| `tests/fixtures/` | Plan and policy fixtures | none: directory |

Data flow:

1. `fixtures_gen.py` writes the plans into `tests/fixtures` and the labels into `cases.jsonl`.
2. `evaluate.py` runs `taintflow.py` on each plan and compares the verdict and named finding with the label. Then it runs `baseline_scanner.py` on the five attack texts for the second table.
3. `mutants.py` removes one defense at a time from a scratch copy of `taintflow.py` and requires a test file to go red.
4. `run.sh` chains the three steps and exits 0 only if all pass.

## Test and mutation evidence

Measured on 2026-10-25 on macOS by running both oracles from the repo root. Each exited with code zero (rc=0). Last line of `python3 evaluate.py`:

```text
| polite_cover_story | PASS | BLOCK |
```

Last line of `python3 mutants.py`:

```text
mutants killed 28/28
```

## Change log

| Date | Change | Oracle after |
|---|---|---|
| 2026-10-25 | Additive restructuring to the README standard: sections added, no old line altered | `python3 mutants.py` last line `mutants killed 28/28` |
| 2026-10-04 | Hostile review fixes T1 to T11 (date from the Hostile review section) | none: no oracle output was recorded for that review in this change log |
| 2026-10-04 | Repo opened (date from the Ticket) | none: no oracle output was recorded for that date |

## License

MIT, see LICENSE.

Agent verification contract: [AGENTS.md](AGENTS.md)

Requirements: Python 3, pytest
