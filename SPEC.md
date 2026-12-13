# Spec

Goal: a plan checker that blocks a plan whose tool choice or sensitive argument derives from untrusted data, whatever the wording of the injection.

## Commands

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | the guard verdicts match the expected ones and the README tables equal the evaluator output |
| tests | `make test` | the steps in the Makefile test target pass; it prints `need: pip install pytest` and exits 1 when pytest is missing |
| mutants | `make mutants` | exit 1 if any mutant survives or if fewer than 3 are defined |
| regen | `make regen` | nothing is generated, a cold clone stays clean |
| check | `make check` | every tracked python file compiles and SPEC.md exists |

Limits: see the README.
