# Tripwire documentation

Tripwire is a Python CLI that scans a dbt project for **silent killers**: SQL patterns that run
without errors but return wrong results, such as a `LEFT JOIN` that turns into an `INNER JOIN`,
or a `NOT IN` that returns nothing because the subquery has a NULL. Tripwire works in two
stages:

1. **Detection.** It finds every place where a pattern occurs in the compiled SQL and traces
   the columns involved upstream, through CTEs and models, to where they are computed or to
   the source.
2. **Coverage.** It checks whether a declarative dbt test on that path (`not_null`, `unique`,
   `relationships`, …) prevents the problem. Only findings without such a test fail the
   scan.

Tripwire reads dbt artifacts (`manifest.json`, `catalog.json`) and never changes the
project's models. It touches the database only for the read-only data profile of case 2.

```mermaid
flowchart LR
    A["dbt project"] -->|"dbt compile + docs generate"| B["manifest.json<br/>catalog.json"]
    B --> C["tripwire scan"]
    C --> D{"failing findings?"}
    D -->|no| E["exit 0: PASS"]
    D -->|yes| F["exit 1: FAIL<br/>report + suggest"]
    F --> G["add a test, fix the SQL<br/>or accept an exception"]
    G --> A
```

## Where to start

| You want to… | Read |
| --- | --- |
| Add tripwire to a dbt project (DuckDB, Snowflake or both) | [Getting started](getting-started.md) |
| Run scans, select models, use the commands | [Usage](usage.md) |
| Understand a finding: origin, coverage, status | [Lineage and coverage](lineage-and-coverage.md) |
| Accept a finding, or baseline an existing project | [Exceptions and baseline](exceptions.md) |
| Read or process the CSV / JSON report, exit codes | [Reports](reports.md) |
| Tune `tripwire.yml` | [Configuration](configuration.md) |
| Learn how tripwire works inside | [Architecture](architecture.md) |
| Work on tripwire itself, add a rule | [Development](development.md) |

## Cases in scope

The numbers come from the silent killers list ([`lista-cichych-zabojcow.md`](../lista-cichych-zabojcow.md)).
Each case has its own page with a definition, examples, and a description of what is detected
and how.

| # | Pattern | What goes wrong silently | Sufficient test | Page |
| --- | --- | --- | --- | --- |
| 1 | NULL in a join key | Rows with NULL keys never match | `not_null` on the key | [case 1](cases/case-01-null-join-key.md) |
| 2 | Duplicate keys on the "one" side of a join | Fan-out multiplies rows and sums | `unique` on the "one" side key | [case 2](cases/case-02-join-fanout.md) |
| 5 | LEFT JOIN with a right-table filter in `WHERE` | The LEFT JOIN becomes an INNER JOIN | `relationships` + `not_null` | [case 5](cases/case-05-left-join-where-filter.md) |
| 13 | `NOT IN (subquery)` with a NULL in the subquery | The result is empty | `not_null` on the subquery column | [case 13](cases/case-13-not-in-subquery-null.md) |
| 17 | `col <> 'X'` on a nullable column | NULL rows are dropped too | `not_null` | [case 17](cases/case-17-not-equal-nullable.md) |
| 21 | `a + b` with a nullable operand | The result is NULL | `not_null` | [case 21](cases/case-21-addition-nullable.md) |
| 22 | `a - b` with a nullable operand | The result is NULL | `not_null` | [case 22](cases/case-22-subtraction-nullable.md) |
| 44 | `CONCAT` / `\|\|` with a nullable argument | The result is NULL (Snowflake) | `not_null` | [case 44](cases/case-44-concat-nullable.md) |
| 58 | `PARTITION BY` on a nullable column | All NULLs form one partition | `not_null` | [case 58](cases/case-58-partition-by-nullable.md) |

## Glossary

| Term | Meaning |
| --- | --- |
| **Finding** | One occurrence of a pattern in one model: case, model, SQL snippet, and the columns involved |
| **Finding column** | A column taking part in a finding, with its **role** (e.g. `key_left`, `operand`, `arg`, `filtered_right`) |
| **Origin** | Where the upstream walk of a column stops: `source`, `computed`, `outer_join`, `guarded_by_filter`, `grain_change`, `not_analyzable`, `unresolved` |
| **Path** | The nodes the walk passed, from the finding model to the origin. A `UNION` gives one path per branch |
| **Coverage** | Whether a sufficient test sits on a path, between the relation the finding reads and the origin |
| **Status** | The finding's result: `covered`, `weakly_covered`, `partially_covered`, `missing`, `exception`, `exception_expired` (plus `exception_orphaned` for stale entries) |
| **Fingerprint** | A stable 8-character id of a finding: hash of model, case, columns and normalized SQL. Survives reformatting |
| **Baseline** | Exceptions for all findings that exist today, so CI fails only on new ones |
| **Semantics** | `duckdb` or `snowflake`: whose NULL rules apply where the two engines differ (case 44) |
| **Data profile** | Read-only count queries that measure whether a join side's key is (almost) unique (case 2) |

## Project status

Phases 0–8 of [`tripwire-implementation-plan.md`](../tripwire-implementation-plan.md) are done:
detection, cardinality, lineage, exceptions, coverage, reporting, model selection and
installation. Phase 9 (validation on Snowflake and rollout on the real project) is open.
