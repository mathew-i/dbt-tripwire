# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. See `tripwire-implementation-plan.md` for the plan and
`lista-cichych-zabojcow.md` for the full list of patterns.

Status: Phase 8 (installation in existing dbt projects).

## Quick start

Tripwire is a Python CLI next to dbt, not a dbt package: install it in the environment where
dbt runs. It reads dbt artifacts with manifest schema v12 (dbt-core 1.8 and later; checked on
1.10 and 1.12) and leaves the project's models alone; `tripwire init` writes two files,
`tripwire.yml` and `tripwire_exceptions.yml`, and deleting them removes tripwire again.

```sh
uv add --dev "dbt-tripwire @ git+https://<git host>/<org>/dbt-tripwire"   # or pip install …
```

Then, from the dbt project root, pick the column for your project:

| Step | DuckDB project | Snowflake project | DuckDB dev + Snowflake prod |
| --- | --- | --- | --- |
| Artifacts | `dbt deps`, `dbt build` (or `dbt run --empty`), `dbt docs generate`, `dbt compile` | the same, against a dev or CI schema: `dbt run --empty --target <ci>` creates the tables without data | as for DuckDB, on the DuckDB target |
| Set up | `tripwire init` | `tripwire init` | `tripwire init` |
| `tripwire.yml` | `dialect: duckdb`, `semantics: duckdb` | `dialect: snowflake`, `semantics: snowflake` | no `dialect` (each manifest's adapter decides), `semantics: snowflake` |
| Scan | `tripwire scan` | `tripwire scan --target <ci> --no-profile` (the profile needs rows and costs credits) | `tripwire scan` in PRs; the Snowflake manifest on a schedule |
| CI | `tripwire init --ci github` | `tripwire init --ci github` | `tripwire init --ci github` |

```sh
tripwire init                                  # detect dialect and semantics, write the two files
tripwire scan                                  # findings table, summary, exit code 0/1/2
tripwire scan --out tripwire.csv --out tripwire.json
tripwire suggest                               # yml snippets with the tests that are missing
tripwire baseline                              # accept every current failing finding
```

Defaults: `target/manifest.json`, `target/catalog.json`, `tripwire.yml` (working directory,
then project directory) and `tripwire_exceptions.yml` in the project directory.

### `tripwire init`

`init` reads `dbt_project.yml`, the latest `manifest.json` (its `target-path`; run
`dbt compile` first, or pass `--dialect`) and the project's profile in `profiles.yml`. The
dialect is the manifest's `metadata.adapter_type`. The project is *dual* when the profile has
both a DuckDB and a Snowflake target; then `tripwire.yml` leaves `dialect` out, so a DuckDB
manifest is read as DuckDB and a Snowflake manifest as Snowflake, and sets
`semantics: snowflake`. `--dialect` and `--semantics` override the detection. An existing
`tripwire.yml` is kept unless `--force`; the exceptions file is never replaced.

`semantics` decides where DuckDB and Snowflake treat NULL differently: case 44 reports `CONCAT`
(and `CONCAT_WS`) only under `snowflake`, since DuckDB's `CONCAT` skips NULL arguments; `||`
is reported under both. Without `semantics` in `tripwire.yml` or `--semantics`, tripwire uses
`snowflake`, which reports more. The scan logs it as `Semantics: … (source)`, and the JSON
report has it in `semantics`.

### Artifact checks

`scan`, `baseline` and `suggest` stop with exit code 2 and the command to run when:

- `manifest.json` is missing (`dbt compile`) or has a manifest schema other than v12 (dbt
  older than 1.8: upgrade dbt; newer: upgrade tripwire);
- `catalog.json` is missing, or is older than `manifest.json` and misses some of its models
  (it was generated for an older state of the project): build the tables (`dbt run --empty`
  is enough) and run `dbt docs generate`.

A catalog older than the manifest that lists every model is fine (the usual order is
`dbt docs generate`, then `dbt compile`). Models missing from a newer catalog were never
built: a warning, and they are listed as not analyzable.

### CI templates

`tripwire init --ci github` writes `.github/workflows/tripwire.yml` in the repository root
(with `working-directory` set when the dbt project is in a subdirectory). It installs with
`uv sync --locked` when the repository has `uv.lock`, else `pip install -r requirements.txt`
(which must list dbt-core, the adapter and dbt-tripwire). Each job runs `dbt deps`, builds the
tables without data (`dbt run --empty`), `dbt docs generate --no-compile`,
`dbt compile --full-refresh` (so `is_incremental()` is false in the compiled SQL) and
`tripwire scan`, and uploads the CSV and JSON reports.

| Project | Jobs | Database |
| --- | --- | --- |
| DuckDB | `tripwire` on every PR | an empty DuckDB file; seeds are loaded. The project's `profiles.yml` if it is in the repository, else a generated one. No credentials |
| Snowflake | `tripwire` on every PR | a dedicated CI schema; a generated profile with key-pair auth from the secrets `SNOWFLAKE_ACCOUNT`, `SNOWFLAKE_USER`, `SNOWFLAKE_PRIVATE_KEY`, `SNOWFLAKE_ROLE`, `SNOWFLAKE_WAREHOUSE`, `SNOWFLAKE_DATABASE`, `SNOWFLAKE_SCHEMA`; runs one at a time; `--no-profile` |
| Dual | `tripwire-duckdb` on PRs, `tripwire-snowflake` weekly (and on manual dispatch) | DuckDB as above in PRs; Snowflake as above on schedule |

Sources must exist in the CI database (`dbt run --empty` reads them with zero rows). The
templates fail on every failing finding that is not in `tripwire_exceptions.yml`: run
`tripwire baseline` once and commit the file, so CI fails only on new findings.

### Pre-commit hook

The repository ships `.pre-commit-hooks.yaml` with two hooks that scan only the models whose
`.sql` files are staged (`tripwire scan --changed-only`):

```yaml
repos:
  - repo: https://<git host>/<org>/dbt-tripwire
    rev: <tag or commit>
    hooks:
      - id: tripwire            # scans target/manifest.json as it is
      # - id: tripwire-compile  # runs `dbt compile` first, so the scan sees the change
```

Both use `language: system`: tripwire and dbt come from the project's environment. The scan
reads compiled SQL, so `tripwire` warns when a staged file is newer than `manifest.json`;
`tripwire-compile` compiles first. For a dbt project below the repository root, add
`args: [--project-dir, <dir>, --manifest, <dir>/target/manifest.json, --catalog,
<dir>/target/catalog.json]`.

## Statuses

Every finding gets one status; exception entries that match nothing get `exception_orphaned`.

| Status | Meaning | Fails by default |
| --- | --- | --- |
| `covered` | a sufficient test (or a `WHERE col IS NOT NULL`) on every path of every column | no |
| `weakly_covered` | some path has only weak tests: `severity: warn`, a `where` config, disabled for the target, a constraint without an enforced contract | no (warning) |
| `partially_covered` | the finding needs several tests (several columns, or case 5's two) and only some exist | yes |
| `missing` | the walk reached the origin without a test; the origin is where to add one | yes |
| `exception` | an entry in the exceptions file accepts the finding | no (info) |
| `exception_expired` | the accepting entry is past its `expires` date | yes |
| `exception_orphaned` | an exception entry that matches no failing finding: the code was fixed, moved, or got a test; remove the entry | no |

`--fail-on` (or `fail_on` in `tripwire.yml`) picks the statuses that fail the scan.

## Development

```sh
uv sync                 # install the package and dev tools (dbt-core, dbt-duckdb)
make check              # ruff, mypy, pytest
make fixture            # build fixtures/dbt_fixture/target/{manifest,catalog}.json
```

`make fixture` runs `dbt deps`, `dbt seed`, `dbt build`, `dbt docs generate` and `dbt compile`
on a fresh DuckDB file (`fixtures/dbt_fixture/fixture.duckdb`). The models are built with rows,
so the case 2 data profile has data to measure. The fixture has no incremental models, so the
compiled SQL is the same full-refresh form as on an empty database.

## Usage

```sh
uv run tripwire scan --manifest target/manifest.json --catalog target/catalog.json
```

`--dialect` defaults to `dialect` in `tripwire.yml`, then to the adapter type in
`manifest.json`. `scan` parses and qualifies every
model, prints how many were parsed and which ones are not analyzable (Python models, unsupported
syntax, columns missing from the catalog), then prints a table of findings: one row per column
involved in a pattern, with the case number, the column's role, the relation it is read from
its origin, the finding's status and the test that covers the column (see "Coverage" below).

Each finding column is walked upstream, through the model's CTEs and then through upstream
models, until its origin: `source` (a source or seed), `computed` (any expression outside the
NULL-preserving allowlist: `COALESCE`, `CASE`, hashes, aggregates, windows, …), `outer_join`
(read from the nullable side of an outer join, after the join), `guarded_by_filter` (the SELECT
that reads it has `WHERE col IS NOT NULL`), `not_analyzable` (Python model, parse failure) or
`unresolved` (relation not in the manifest). Renames, bare columns and allowlisted functions
(`UPPER`, `LOWER`, `TRIM`, `LTRIM`, `RTRIM`, plain `CAST`, `ROUND`, `ABS`, `SUBSTR`) continue;
`UNION` branches the walk, so a column can have several origins. A column in a join's `ON` is
traced into the joined relation; case 5 traces the filtered right-table column into its
relation too. Case 2 keys follow only bare columns and stop at the first model that changes
the grain (`grain_change`: join, `UNION`, `GROUP BY`, `DISTINCT`, `QUALIFY`, `UNNEST`).
Results per (node, column) are cached for the whole scan.

Case 2 (fan-out) reports only the "one" side of a join: the side where a row of the other
side matches at most one row, or almost always does. It is measured on the data, with no
settings to add to the project: for each join side, tripwire groups the input relation (or the
CTE / subquery, built from the model's own `WITH` clause) by the join key and counts keys that
repeat. The side is "one" when duplicated keys / all distinct keys is at most 1%
(`almost_unique_max_dup_ratio`); NULL keys do not count, they are case 1. The measured
`dup_ratio` of both sides is in the finding's note. A uniqueness test the data contradicts does
not make a side "one"; the note says so. All join sides of a model go into one read-only
`count` query, and results are cached for the whole scan.

The profile connects the way dbt does, from the active target in `profiles.yml`: on DuckDB it
opens the database file read-only; on other adapters (Snowflake) it runs `dbt show --inline`
through the project's own dbt connection, so dbt-core and the adapter must be installed where
tripwire runs. `--project-dir` (default: the parent of the manifest's directory),
`--profiles-dir` and `--target` work as in dbt; `--profile-db path.duckdb` picks a DuckDB file
directly. When a relation is empty or not built, or the profile cannot connect, tripwire falls
back to a uniqueness test or constraint, then to the SQL shape (`GROUP BY`, `DISTINCT`,
`QUALIFY ROW_NUMBER() … = 1`, also through pass-through CTEs and models); such findings are
marked "not profiled". `--no-profile` uses only the fallback. Joins with no "one" side are
counted as `many_to_many` and not reported.

### Coverage

For every finding column, tripwire looks for a declarative dbt test on the column's path: from
the relation the finding reads the column from, up through every model the walk passes, to the
origin. The first sufficient test stops the walk; the nodes above it are not checked. Tests on
the finding model itself or downstream of it do not count, and neither do singular tests.

| Case | Sufficient test on a path column |
| --- | --- |
| 1, 13, 17, 21, 22, 44, 58 | `not_null`, `dbt_expectations.expect_column_values_to_not_be_null`, a `not_null` or `primary_key` constraint |
| 2 | `unique`, `dbt_utils.unique_combination_of_columns` (and the `dbt_expectations` uniqueness tests), a `primary_key` or `unique` constraint, on the "one" side key or a subset of it |
| 5 | `relationships` from the left join key to the right join key, and not_null on the filtered right column: both |

A `WHERE col IS NOT NULL` that stopped the walk (`guarded_by_filter`) also covers the column.
`accepted_values` (it ignores NULL) and `unique` do not prove not-null. A test with
`severity: warn`, a `where` config, disabled for the target the manifest was built for, or a
constraint without an enforced contract is weak: it is recorded and the walk goes on, since a
full test may sit further up.

The resulting statuses are described under Statuses above.

A column with several origins (`UNION`) is as covered as its worst branch. Custom generic tests
count once they are listed in `tripwire.yml` (`not_null_tests`, `uniqueness_tests`,
`relationship_tests`, see below).

### Exceptions and baseline

Findings the team accepts go into `tripwire_exceptions.yml` at the root of the dbt project
(`--exceptions` picks another file; the project directory is `--project-dir`, default the
parent of the manifest's directory):

```yaml
exceptions:
  - case: 21
    model: fct_orders          # node name or unique_id
    column: discount           # optional; without it the whole case in the model
    fingerprint: 3f9a1c2e      # optional; ties the exception to one expression
    reason: "discount defaults to 0 in stg_orders, NULL is impossible"   # required
    owner: aga                 # optional
    expires: 2027-06-30        # optional; valid through this day
```

The same entries can live in a model's yml under `meta: {tripwire: {exceptions: [...]}}`
(there `model` defaults to that model). The most specific entry decides: fingerprint, then
model + case + column, then model + case. A matched finding gets `exception` (accepted) or
`exception_expired` (the entry is past `expires`; fails again); an unmatched one keeps its
coverage status. `covered` findings need no exception and are not matched, so an entry whose
findings all got a test is listed as `exception_orphaned`, like an entry that matches no
finding. An entry without a
`reason`, or with an unknown key, stops the scan with the file and line.

The fingerprint is a short hash of the model, case, column names and the normalized SQL of the
expression: reformatting keeps it, changing the expression changes it. `scan` shows it per
finding.

```sh
uv run tripwire baseline --manifest target/manifest.json --catalog target/catalog.json
```

`baseline` adds every current failing finding (`missing`, `partially_covered`) to the exceptions file with its fingerprint and
reason `baseline YYYY-MM`, keeping existing entries and comments. After it, `scan` reports 0
failing findings, and only new expressions fail.

### Reports and exit codes

After the findings table, `scan` prints a summary of findings per case and status, the runtime
and the result. `--out` writes the report to a file (repeat it for several files); the format
comes from the extension (`.json`, anything else CSV) or from `--format csv|json`.

The CSV has one row per finding column per origin (a column read from a `UNION` has one row
per branch):

| Column | What |
| --- | --- |
| `finding_id` | `F001`, … in report order; changes when findings are added, use `fingerprint` to track one |
| `case`, `model`, `snippet` | case number, model name, the matched SQL |
| `column`, `role` | the column as read in the model and its part in the pattern |
| `path` | node names the walk passed, `>`-separated, finding model first |
| `origin_node`, `origin_column`, `origin_kind` | where the walk stopped |
| `coverage_status` | this path's coverage: `covered`, `weakly_covered`, `missing` |
| `status` | the finding's status (see Statuses), the one `--fail-on` looks at |
| `test_name`, `test_node`, `test_column` | the sufficient test on this path, else the nearest weak one |
| `fingerprint`, `note` | stable id; rule note and the exception reason |

The JSON report has the same data nested (finding > columns > origins with their coverage
path and weak tests), the summary by status and case, orphaned exceptions, the runtime and the
scan counters.

| Exit code | When |
| --- | --- |
| 0 | no finding has a `--fail-on` status |
| 1 | at least one does (default: `missing`, `partially_covered`, `exception_expired`) |
| 2 | tool error: missing or invalid artifacts, `tripwire.yml` or exceptions file, bad option |

`--fail-on none` never fails on findings; adding `exception_orphaned` also fails on stale
exception entries.

### Suggest

```sh
uv run tripwire suggest > suggested.yml
```

`suggest` prints, for every failing finding, the test that would cover each path without
one, placed at the path's origin and grouped by the yml file that declares the node
(`patch_path` of a model, the sources file of a source; a model without a yml file gets a new
`<model>.yml` next to its SQL):

| Case | Suggested test |
| --- | --- |
| 1, 13, 17, 21, 22, 44, 58 | `not_null` (the first column test in `not_null_tests`) |
| 2 | `unique`; for a key of several columns `dbt_utils.unique_combination_of_columns` |
| 5 | `relationships` from the left join key to the right key's relation; `not_null` on the filtered column |

A comment above each test lists the findings it fixes. The snippets use `data_tests:`
(`tests:` before dbt 1.8) and `arguments:` (from dbt 1.10), following the manifest's dbt
version. Merge them into the files, then run `dbt test`: a failing new test means the data has
the problem, and the SQL needs a fix instead. Findings no test can cover (a column read from
the nullable side of an outer join in the finding model itself) get an exception entry with
an empty `reason`; the scan refuses it until someone writes why the finding is acceptable.
The scan summary goes to stderr, so stdout holds only the snippets.

### Model selection

`scan`, `baseline` and `suggest` take dbt's own selector options, so you can check only the
models you work on:

```sh
uv run tripwire scan --select fct_orders                 # one model
uv run tripwire scan --select +fct_orders                # the model and its parents
uv run tripwire scan --select tag:finance --exclude stg_orders
uv run tripwire scan --select path:models/marts
uv run tripwire scan --selector nightly                  # a selector from selectors.yml
uv run tripwire scan --select state:modified --state prod-artifacts/
uv run tripwire scan --changed-only                      # models whose .sql is staged in git
```

Tripwire asks dbt which models match (`dbt ls --resource-type model`, run in the project
directory with `--profiles-dir` and `--target` passed through), so `dbt` must be on `PATH`.
`dbt ls` writes its files to a temporary directory and never touches `target/manifest.json`.
`state:` selectors need `--state`, a directory with the manifest.json to compare against
(e.g. the production run's artifacts). `--changed-only` selects `path:<file>` for every
`.sql` file staged in git (for a pre-commit hook); it cannot be combined with `--select`.

The rules run only on the selected models. Lineage, the test index, the case 2 profile and
the exceptions still see the whole project, so a finding in a selected model has the same
origins, coverage and fingerprint as in a full scan; a test on an unselected staging model or
source still covers it. Only `finding_id` differs, as it numbers the report's rows. Also:

- `Scope: N of M models (...)` is logged; `Parsed:` and the not analyzable list still cover
  the whole project, followed by how many of the selected models are not analyzable.
- A selection with no model (e.g. `state:modified` on a PR that changes no model) prints
  `Nothing to scan` and exits 0.
- Exception entries for models outside the selection are neither applied nor reported as
  `exception_orphaned`, so `--fail-on exception_orphaned` works on partial scans.
- `baseline --select` adds entries only for the selected models' findings.
- Selected models missing from the manifest (it is older than the project) are listed with a
  hint to re-run `dbt compile`.
- Ephemeral models are inlined into the models that use them; tripwire prints which models
  to select to see their findings.
- The JSON report has `selection` (the options, selected and total model counts); `null` for a
  full scan.

### Configuration

`--config` points to `tripwire.yml` (default: `tripwire.yml` in the working directory, else in
the project directory, if present):

```yaml
dialect: duckdb                      # default: the manifest's adapter type; --dialect wins
semantics: duckdb                    # case 44 NULL rules: duckdb or snowflake (default); --semantics wins
enabled_cases: [1, 2, 5, 13, 17, 21, 22, 44, 58]
fail_on: [missing, partially_covered, exception_expired]   # --fail-on wins
almost_unique_max_dup_ratio: 0.01    # data profile: max duplicated keys / distinct keys for "one"
uniqueness_tests:                    # case 2 fallback and coverage: test -> kwarg with the key columns
  unique: column_name
  dbt_utils.unique_combination_of_columns: combination_of_columns
not_null_tests:                      # coverage: test name -> kwarg naming the column
  not_null: column_name
  dbt_expectations.expect_column_values_to_not_be_null: column_name
relationship_tests:                  # coverage, case 5: test name -> kwarg with the target column
  relationships: field
null_preserving_functions:           # upstream walk continues through these (default below)
  [upper, lower, trim, ltrim, rtrim, cast, round, abs, substr]
```

A mapping given in `tripwire.yml` replaces its default, so list the default tests next to the
custom ones.

## CI

`.github/workflows/ci.yml` has three jobs. `check` runs ruff, mypy and pytest. `tripwire` builds
the fixture artifacts (`make fixture`) and runs the gate, `make scan`:

```sh
tripwire scan --exceptions ci/fixture_exceptions.yml \
  --fail-on missing,partially_covered,exception_expired \
  --out reports/tripwire-report.csv --out reports/tripwire-report.json
```

`ci/fixture_exceptions.yml` is the baseline of every finding planted in the fixture, so the
job fails only on findings a change introduces; a change that only reformats SQL keeps every
fingerprint and passes. The reports are uploaded as the `tripwire-report` artifact, and the
job summary shows the counts per status and the runtime (about 0.1 s for the scan on the
fixture, 10 s budget). After planting a new case on purpose, regenerate the baseline with
`make ci-baseline`. The fixture is built with data (`dbt build`), not on an empty DuckDB file,
because the case 2 profile measures the data, and without it the findings differ.

On pull requests, `tripwire-changed` scans only the models the PR modifies. It parses the base
branch's fixture into a state directory (`make state-manifest BASE_DIR=<base checkout>
STATE_DIR=<dir>`, `dbt parse`, no database) and runs `make scan-changed STATE_DIR=<dir>`,
i.e. `make scan` with `--select state:modified --state <dir>`. A PR that changes no model
passes with `Nothing to scan`. Its reports are uploaded as `tripwire-changed-report`.

## Fixture

`fixtures/dbt_fixture/` is a small dbt project on DuckDB where every in-scope case is planted on
purpose, once in an unsafe form and once in a safe form. `expected_findings.yml` is the contract:
it lists what must be reported and what must not be reported. Its yml files also plant coverage variants
(Phase 6): a test at the source, a test in the middle of a path, weak tests (`severity: warn`,
`where`, disabled for the target), a custom generic test (`is_present`), a singular test and a
test downstream of a finding; `expected_findings.yml` lists the coverage status of each.
`tests/golden/fixture_report.csv` is the scan's CSV report of the fixture; regenerate it with
`UPDATE_GOLDEN=1 uv run pytest tests/test_report.py` after an intended change, and review the
diff.
