# Usage

Tripwire has four commands. Run them from the dbt project root, or point to the artifacts with
`--manifest`, `--catalog` and `--project-dir`.

| Command | What it does | Writes |
| --- | --- | --- |
| `tripwire init` | Detects dialect and semantics; creates the config files ([Getting started](getting-started.md#tripwire-init)) | `tripwire.yml`, `tripwire_exceptions.yml`, optionally a CI workflow |
| `tripwire scan` | Detects, traces, checks coverage, applies exceptions; prints the table and summary; exits 0/1/2 | report files given with `--out` |
| `tripwire suggest` | Prints yml snippets with the tests that would cover the failing findings | nothing (stdout) |
| `tripwire baseline` | Accepts every current failing finding as an exception | appends to the exceptions file |

```sh
tripwire scan                                  # findings table, summary, exit code
tripwire scan --out tripwire.csv --out tripwire.json
tripwire suggest > suggested.yml
tripwire baseline
tripwire --version
```

## Options shared by `scan`, `suggest` and `baseline`

| Option | Default | Meaning |
| --- | --- | --- |
| `--manifest PATH` | `target/manifest.json` | dbt manifest with compiled SQL |
| `--catalog PATH` | `target/catalog.json` | dbt catalog with the columns |
| `--project-dir DIR` | parent of the manifest's directory | dbt project: profile connection, exceptions file, `dbt ls` |
| `--config PATH` | `tripwire.yml` in the working directory, else in the project directory | settings ([Configuration](configuration.md)) |
| `--exceptions PATH` | `tripwire_exceptions.yml` in the project directory | accepted findings ([Exceptions](exceptions.md)) |
| `--dialect NAME` | `dialect` in `tripwire.yml`, else the manifest's adapter type | `duckdb` or `snowflake` |
| `--semantics NAME` | `semantics` in `tripwire.yml`, else `snowflake` | whose NULL rules apply where engines differ (case 44) |
| `--no-profile` | profile on | do not query data for case 2 |
| `--profiles-dir DIR`, `--target NAME` | as dbt | dbt profile for the data profile and `dbt ls` |
| `--profile-db PATH` | the active DuckDB target's file | DuckDB file to profile in |
| `--select`, `-s`, `--exclude`, `--selector`, `--state` | whole project | model selection, see below |

`scan` only:

| Option | Meaning |
| --- | --- |
| `--out PATH` | Write a report; repeat for several files. Format from the extension (`.json` is JSON, anything else CSV) |
| `--format csv\|json` | Force the format of every `--out` |
| `--fail-on LIST` | Comma-separated statuses that exit 1, or `none`. Default: `fail_on` in `tripwire.yml` (`missing,partially_covered,exception_expired`) |
| `--changed-only` | Scan only models whose `.sql` files are staged in git (pre-commit) |

## Reading the scan output

```text
Dialect: duckdb
Semantics: snowflake (default)
Parsed: 17
Not analyzable: 1
  model.tripwire_fixture.py_order_counts: python model
Profile: duckdb /…/fixture.duckdb
Joins: 5 with a one side (0 not profiled), 1 many_to_many
Profile queries: 5
Lineage: 33 columns traced, … upstream steps (… cached)
Tests: … generic tests, … constraints indexed
Exceptions: 0 (file: none)
Findings: 21
Status: … failing (… missing, … partially_covered, … exception_expired), … weakly_covered, … covered, …

CASE  MODEL  COLUMN  ROLE  READ FROM  ORIGIN  STATUS  TEST  FINGERPRINT  SNIPPET  NOTE
…
CASE  covered  weakly_covered  partially_covered  missing  exception  exception_expired  TOTAL
…
Runtime: 0.14s
Result: FAIL (--fail-on missing,partially_covered,exception_expired)
```

| Line | Meaning |
| --- | --- |
| `Parsed` / `Not analyzable` | Models parsed and qualified, and those that could not be, with the reason (whole project, also with `--select`) |
| `Profile` | Where the case 2 data profile runs, or why it is off or unavailable |
| `Joins` | Joins with a "one" side (reported by case 2 when their key is not covered), how many were decided without data, and `many_to_many` joins (not reported) |
| `Lineage` | How many columns were traced upstream, and the cache hits |
| findings table | One row per finding column: case, model, column, role, relation read from, origin, status, test on its path, fingerprint, SQL snippet, note |
| summary table | Findings per case and status |
| `Result` | `PASS` or `FAIL` and the statuses that fail |

## Model selection

`scan`, `baseline` and `suggest` take dbt's selector options, so you can check only the
models you work on:

```sh
tripwire scan --select fct_orders                 # one model
tripwire scan --select +fct_orders                # the model and its parents
tripwire scan --select tag:finance --exclude stg_orders
tripwire scan --select path:models/marts
tripwire scan --selector nightly                  # a selector from selectors.yml
tripwire scan --select state:modified --state prod-artifacts/
tripwire scan --changed-only                      # models whose .sql is staged in git
```

```mermaid
flowchart LR
    A["--select / --exclude /<br/>--selector / --state"] --> B["dbt ls --resource-type model<br/>(temp target-path)"]
    G["--changed-only"] --> H["git diff --cached *.sql"] --> I["--select path:file …"] --> B
    B --> C["selected unique_ids"]
    C --> D["rules run on<br/>selected models only"]
    E["whole manifest"] --> F["lineage, tests, profile,<br/>exceptions"]
    F --> D
```

Tripwire asks dbt which models match (`dbt ls --resource-type model`, run in the project
directory with `--profiles-dir` and `--target` passed through), so `dbt` must be on `PATH`.
`dbt ls` writes to a temporary directory and never touches `target/manifest.json`.
`state:` selectors need `--state`. `--changed-only` cannot be combined with `--select`.

The rules run only on the selected models. Lineage, the test index, the case 2 profile and the
exceptions still see the whole project. A finding in a selected model therefore has the same
origins, coverage and fingerprint as in a full scan, and a test on an unselected staging model
still covers it. Also:

- The scan logs `Scope: N of M models (...)`. `Parsed:` and the not analyzable list still
  cover the whole project, followed by how many of the selected models are not analyzable.
- A selection with no model (e.g. `state:modified` on a PR that changes no model) prints
  `Nothing to scan` and exits 0.
- Exception entries for models outside the selection are neither applied nor reported as
  `exception_orphaned`.
- `baseline --select` adds entries only for the selected models' findings.
- If some selected models are missing from the manifest, which means it is older than the
  project, the scan lists them with a hint to re-run `dbt compile`.
- Ephemeral models are inlined into the models that use them. Tripwire prints which models
  to select to see their findings.

## Suggest

```sh
tripwire suggest > suggested.yml
```

For every failing finding, `suggest` prints the test that would cover each path without one.
The test is placed at the path's origin, and the snippets are grouped by the yml file that
declares the node: the `patch_path` of a model, the sources file of a source. A model without a
yml file gets a new `<model>.yml` next to its SQL.

| Case | Suggested test |
| --- | --- |
| 1, 13, 17, 21, 22, 44, 58 | `not_null` (the first entry in `not_null_tests`) |
| 2 | `unique`; for a key of several columns, `dbt_utils.unique_combination_of_columns` |
| 5 | `relationships` from the left join key to the right key's relation; `not_null` on the filtered column |

A comment above each test lists the findings it fixes. The snippets use `data_tests:`
(`tests:` before dbt 1.8) and `arguments:` (from dbt 1.10), following the manifest's dbt
version. Merge them into the files and run `dbt test`. If a new test fails, the data really
has the problem, and the SQL needs a fix instead.

Some findings cannot be covered by any test: a column read from the nullable side of an outer
join in the finding model itself. For those, `suggest` prints an exception entry with an empty
`reason`. The scan refuses the entry until someone writes why the finding is acceptable. The
scan summary goes to stderr, so stdout holds only the snippets.

## Typical workflows

```mermaid
flowchart TD
    subgraph dev["Developer"]
        A["edit model"] --> B["dbt compile"]
        B --> C["tripwire scan --select model"]
        C -->|FAIL| D["tripwire suggest --select model"]
        D --> E["add test / fix SQL /<br/>exception with reason"]
        E --> B
        C -->|PASS| F["commit<br/>(pre-commit: --changed-only)"]
    end
    subgraph ci["CI"]
        F --> G["dbt run --empty, docs generate, compile"]
        G --> H["tripwire scan<br/>against the baseline"]
        H -->|new finding| I["PR fails"]
        H -->|none| J["PR passes"]
    end
```
