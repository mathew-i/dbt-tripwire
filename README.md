# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. See `tripwire-implementation-plan.md` for the plan and
`lista-cichych-zabojcow.md` for the full list of patterns.

Status: Phase 6 (test inventory and coverage).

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

`--dialect` defaults to the adapter type in `manifest.json`. `scan` parses and qualifies every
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

| Status | When | Fails |
| --- | --- | --- |
| `covered` | a sufficient test on every path of every column | no |
| `weakly_covered` | only weak tests on some path | no (warning) |
| `partially_covered` | the finding needs several tests (several columns, or case 5's two) and only some exist | yes |
| `missing` | the origin is reached without a test; the origin is where to add one | yes |
| `exception` | an exception matches (see below) | no |
| `exception_expired` | the matching exception is past `expires` | yes |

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

`--config` points to `tripwire.yml` (default: `./tripwire.yml` if present):

```yaml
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

## Fixture

`fixtures/dbt_fixture/` is a small dbt project on DuckDB where every in-scope case is planted on
purpose, once in an unsafe form and once in a safe form. `expected_findings.yml` is the contract:
it lists what must be reported and what must not be reported. Its yml files also plant coverage variants
(Phase 6): a test at the source, a test in the middle of a path, weak tests (`severity: warn`,
`where`, disabled for the target), a custom generic test (`is_present`), a singular test and a
test downstream of a finding; `expected_findings.yml` lists the coverage status of each.
