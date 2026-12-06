# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. See `tripwire-implementation-plan.md` for the plan and
`lista-cichych-zabojcow.md` for the full list of patterns.

Status: Phase 3 (join cardinality for case 2).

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
involved in a pattern, with the case number, the column's role and the relation it is read from.
Upstream tracing and test coverage come in later phases.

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

`--config` points to `tripwire.yml` (default: `./tripwire.yml` if present):

```yaml
almost_unique_max_dup_ratio: 0.01    # data profile: max duplicated keys / distinct keys for "one"
uniqueness_tests:                    # fallback: test name -> kwarg with the key columns
  unique: column_name
  dbt_utils.unique_combination_of_columns: combination_of_columns
```

## Fixture

`fixtures/dbt_fixture/` is a small dbt project on DuckDB where every in-scope case is planted on
purpose, once in an unsafe form and once in a safe form. `expected_findings.yml` is the contract:
it lists what must be reported and what must not be reported.
