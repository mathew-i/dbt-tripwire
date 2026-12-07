# Development

## Setup

```sh
uv sync                 # the package and dev tools (dbt-core, dbt-duckdb, pytest, ruff, mypy)
make fixture            # build fixtures/dbt_fixture/target/{manifest,catalog}.json and its data
make check              # ruff, mypy (strict), pytest
```

| Make target | What |
| --- | --- |
| `fixture` | `dbt deps`, `seed`, `build`, `docs generate`, `compile` on a fresh `fixtures/dbt_fixture/fixture.duckdb` |
| `lint`, `typecheck`, `test`, `check` | ruff (lint + format check), mypy, pytest, all three |
| `scan` | The CI gate: scan the fixture against `ci/fixture_exceptions.yml` |
| `scan-changed` | `scan` with `--select state:modified --state $(STATE_DIR)` |
| `state-manifest BASE_DIR=…` | `dbt parse` another checkout's fixture into `STATE_DIR` |
| `ci-baseline` | Regenerate `ci/fixture_exceptions.yml` after planting a case on purpose |
| `clean` | Remove reports, state and fixture build outputs |

The fixture is built with data (`dbt build`), not on an empty database, because the case 2
profile measures data. It has no incremental models, so its compiled SQL is the same
full-refresh form as on an empty database.

## Repository layout

```text
dbt-tripwire/
├── src/tripwire/            # the package (see Architecture)
│   ├── rules/               # one module per case + base.py, helpers.py
│   └── templates/github/    # CI templates written by `tripwire init --ci github`
├── tests/                   # pytest; golden/fixture_report.csv
├── fixtures/dbt_fixture/    # dbt project on DuckDB with every case planted
│   └── expected_findings.yml
├── ci/                      # fixture baseline for CI, job summary script
├── docs/                    # this documentation; docs/cases/ one page per case
├── .github/workflows/ci.yml
├── .pre-commit-hooks.yaml
├── tripwire-implementation-plan.md
└── lista-cichych-zabojcow.md  # the silent killers list (Polish)
```

## The fixture is the contract

`fixtures/dbt_fixture/` is a small dbt project on DuckDB. Every in-scope case is planted on
purpose, once in an unsafe form (`U01`, …) and once in a safe form (`S01`, …).
`expected_findings.yml` lists what must be reported (with columns, roles, origins, coverage)
and what must not be reported. Its yml files also plant coverage variants: a test at the
source, a test in the middle of a path, weak tests (`severity: warn`, `where`, disabled for
the target), a custom generic test (`is_present`), a singular test and a test downstream of a
finding.

```mermaid
flowchart LR
    E["expected_findings.yml"] --> T1["test_fixture.py<br/>snippets exist in compiled SQL"]
    E --> T2["test_rules_fixture.py<br/>findings, no extra"]
    E --> T3["test_lineage / test_coverage_fixture<br/>origins, coverage"]
    E --> T4["test_report.py<br/>rows = golden CSV"]
    G["tests/golden/fixture_report.csv"] --> T4
    T4 --> T5["test_selection.py<br/>--select rows = full-scan rows"]
```

`tests/golden/fixture_report.csv` is the scan's CSV report of the fixture. After an intended
change, regenerate it with `UPDATE_GOLDEN=1 uv run pytest tests/test_report.py` and review the
diff.

**Rule of thumb:** every bug found on a real project becomes a planted case in the fixture
before it is fixed.

## Adding a rule

```mermaid
flowchart TD
    A["Plant an unsafe and a safe form<br/>in a fixture model"] --> B["Add both to expected_findings.yml<br/>(findings / must_not_report)"]
    B --> C["make fixture"]
    C --> D["rules/cNN_name.py:<br/>class with case = NN, detect(ctx)"]
    D --> E["Register in rules/__init__.py ALL_RULES<br/>and config.ALL_CASES"]
    E --> F["Coverage: which tests are sufficient<br/>(coverage.py / config.py)"]
    F --> G["suggest.py: which test to suggest"]
    G --> H["Unit tests in tests/test_rules.py"]
    H --> I["UPDATE_GOLDEN=1, make ci-baseline,<br/>docs/cases/case-NN-….md"]
```

A rule is a class with a `case` attribute and a `detect(ctx: ModelContext) -> list[Finding]`
method:

- `ctx.tree` is the qualified tree; `ctx.model.raw` is the tree before qualification.
- `ctx.finding_columns(columns, role)` resolves each column's relation and traces it
  upstream.
- `make_finding(ctx, case, node, columns, note=…)` builds the finding with snippet and
  fingerprint.
- `helpers.py` has the shared NULL logic: `null_propagating_columns()` collects columns whose
  NULL reaches the result; `unguarded()` drops columns guarded by `COALESCE`,
  `CASE WHEN … IS NULL`, `OR col IS NULL` and similar.

Write each rule against the qualified tree, and also handle shapes that `qualify()` rewrites
(Snowflake `NOT IN` becomes `<> ALL`). Normalize identifiers before comparing names, since
Snowflake upper-cases unquoted names and DuckDB does not.

## CI of this repository

`.github/workflows/ci.yml` has three jobs:

| Job | What |
| --- | --- |
| `check` | ruff, mypy, `make fixture`, pytest |
| `tripwire` | `make fixture`, `make scan` against `ci/fixture_exceptions.yml`; fails only on findings a change introduces; uploads `tripwire-report` and writes the job summary |
| `tripwire-changed` | On PRs: parses the base branch's fixture into a state directory and runs `make scan-changed` (`--select state:modified`) |

`ci/fixture_exceptions.yml` is the baseline of every finding planted in the fixture. A change
that only reformats SQL keeps every fingerprint and passes.

## Conventions

- Pin sqlglot (`pyproject.toml`); upgrade on purpose and re-run the fixture suite.
- Allowlists, sufficient tests and thresholds go in `tripwire.yml`, not in code.
- mypy runs in strict mode; ruff with line length 100.
- The implementation plan ([`tripwire-implementation-plan.md`](../tripwire-implementation-plan.md))
  records what each phase decided and verified; update its checkboxes with the change.
