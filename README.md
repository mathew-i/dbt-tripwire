# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. See `tripwire-implementation-plan.md` for the plan and
`lista-cichych-zabojcow.md` for the full list of patterns.

Status: Phase 5 (exceptions and baseline).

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
and its origin. Test coverage comes in a later phase.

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
model + case + column, then model + case. Each finding gets a status: `open` (no exception;
fails), `exception` (accepted), `exception_expired` (the entry is past `expires`; fails
again). Entries that match no finding are listed as `exception_orphaned`. An entry without a
`reason`, or with an unknown key, stops the scan with the file and line.

The fingerprint is a short hash of the model, case, column names and the normalized SQL of the
expression: reformatting keeps it, changing the expression changes it. `scan` shows it per
finding.

```sh
uv run tripwire baseline --manifest target/manifest.json --catalog target/catalog.json
```

`baseline` adds every current `open` finding to the exceptions file with its fingerprint and
reason `baseline YYYY-MM`, keeping existing entries and comments. After it, `scan` reports 0
failing findings, and only new expressions fail.

`--config` points to `tripwire.yml` (default: `./tripwire.yml` if present):

```yaml
almost_unique_max_dup_ratio: 0.01    # data profile: max duplicated keys / distinct keys for "one"
uniqueness_tests:                    # fallback: test name -> kwarg with the key columns
  unique: column_name
  dbt_utils.unique_combination_of_columns: combination_of_columns
null_preserving_functions:           # upstream walk continues through these (default below)
  [upper, lower, trim, ltrim, rtrim, cast, round, abs, substr]
```

## Fixture

`fixtures/dbt_fixture/` is a small dbt project on DuckDB where every in-scope case is planted on
purpose, once in an unsafe form and once in a safe form. `expected_findings.yml` is the contract:
it lists what must be reported and what must not be reported.
