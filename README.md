# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. See `tripwire-implementation-plan.md` for the plan and
`lista-cichych-zabojcow.md` for the full list of patterns.

Status: Phase 1 (loading dbt artifacts and parsing SQL).

## Development

```sh
uv sync                 # install the package and dev tools (dbt-core, dbt-duckdb)
make check              # ruff, mypy, pytest
make fixture            # build fixtures/dbt_fixture/target/{manifest,catalog}.json
```

`make fixture` runs `dbt deps`, `dbt seed`, `dbt compile` and `dbt docs generate` against a fresh,
empty DuckDB file (`fixtures/dbt_fixture/fixture.duckdb`), so incremental models compile in
full-refresh form.

## Usage

```sh
uv run tripwire scan --manifest target/manifest.json --catalog target/catalog.json
```

`--dialect` defaults to the adapter type in `manifest.json`. For now `scan` parses and qualifies
every model and prints how many were parsed and which ones are not analyzable (Python models,
unsupported syntax, columns missing from the catalog).

## Fixture

`fixtures/dbt_fixture/` is a small dbt project on DuckDB where every in-scope case is planted on
purpose, once in an unsafe form and once in a safe form. `expected_findings.yml` is the contract:
it lists what must be reported and what must not be reported.
