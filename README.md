# dbt-tripwire

Tripwire is a Python CLI that scans a dbt project for "silent killers": SQL patterns that run
without errors but return wrong results. It finds each pattern in the compiled SQL, traces the
columns involved upstream to their origin, and checks whether a dbt test on that path prevents
the problem. Only findings without such a test fail the scan, and CI can fail on new ones only.

```mermaid
flowchart LR
    A["manifest.json<br/>catalog.json"] --> B["detect<br/>9 patterns"]
    B --> C["trace columns<br/>upstream"]
    C --> D["find tests<br/>on the path"]
    D --> E["exceptions /<br/>baseline"]
    E --> F["report<br/>exit 0 / 1 / 2"]
```

| # | Pattern | What goes wrong silently |
| --- | --- | --- |
| [1](docs/cases/case-01-null-join-key.md) | NULL in a join key | Rows with NULL keys never match |
| [2](docs/cases/case-02-join-fanout.md) | Duplicate keys on the "one" side of a join | Fan-out multiplies rows and sums |
| [5](docs/cases/case-05-left-join-where-filter.md) | LEFT JOIN with a right-table filter in `WHERE` | LEFT JOIN becomes INNER JOIN |
| [13](docs/cases/case-13-not-in-subquery-null.md) | `NOT IN (subquery)` with a NULL in the subquery | Result is empty |
| [17](docs/cases/case-17-not-equal-nullable.md) | `col <> 'X'` on a nullable column | NULL rows are dropped too |
| [21](docs/cases/case-21-addition-nullable.md) | `a + b` with a nullable operand | Result is NULL |
| [22](docs/cases/case-22-subtraction-nullable.md) | `a - b` with a nullable operand | Result is NULL |
| [44](docs/cases/case-44-concat-nullable.md) | `CONCAT` / `\|\|` with a nullable argument | Result is NULL on Snowflake |
| [58](docs/cases/case-58-partition-by-nullable.md) | `PARTITION BY` on a nullable column | All NULLs form one partition |

Status: Phases 0–8 of [the implementation plan](tripwire-implementation-plan.md) are done
(DuckDB and Snowflake dbt projects, dbt-core 1.8+). Phase 9 (Snowflake validation and
rollout) is open.

## Quick start

Install it in the environment where dbt runs (tripwire is a CLI, not a dbt package):

```sh
uv add --dev "dbt-tripwire @ git+https://<git host>/<org>/dbt-tripwire"   # or pip install …
```

From the dbt project root:

```sh
dbt deps
dbt build                      # or `dbt run --empty`; data is needed only for the case 2 profile
dbt docs generate              # catalog.json: the columns tripwire resolves SQL with
dbt compile                    # manifest.json with the compiled SQL

tripwire init                  # tripwire.yml (dialect, semantics) + tripwire_exceptions.yml
tripwire scan                  # findings table, summary, exit code 0/1/2
tripwire suggest               # yml snippets with the tests that are missing
tripwire baseline              # accept today's findings, so CI fails only on new ones
tripwire init --ci github      # GitHub Actions workflow for DuckDB / Snowflake / dual projects
```

## Documentation

| Page | Contents |
| --- | --- |
| [Overview](docs/index.md) | What tripwire does, glossary, all cases |
| [Getting started](docs/getting-started.md) | Install, `tripwire init`, DuckDB / Snowflake / dual projects, CI templates, pre-commit |
| [Usage](docs/usage.md) | Commands and options, scan output, model selection, `suggest` |
| [Lineage and coverage](docs/lineage-and-coverage.md) | Origins, sufficient and weak tests, statuses |
| [Exceptions and baseline](docs/exceptions.md) | Accepting findings, fingerprints, baseline |
| [Reports](docs/reports.md) | CSV and JSON formats, exit codes |
| [Configuration](docs/configuration.md) | `tripwire.yml` |
| [Architecture](docs/architecture.md) | Pipeline, modules, data model, design decisions |
| [Development](docs/development.md) | Setup, the fixture contract, adding a rule, CI |
| [Cases](docs/index.md#cases-in-scope) | One page per pattern: definition, examples, detection |

## Development

```sh
uv sync                 # package and dev tools (dbt-core, dbt-duckdb)
make fixture            # build the fixture dbt project's artifacts
make check              # ruff, mypy, pytest
```

See [Development](docs/development.md).
