# Lineage and coverage

A finding alone says only that a pattern exists. To decide whether it is a real risk, tripwire
answers two questions for every finding column:

1. **Where does the column come from?** It walks the column upstream (lineage) to its origin.
2. **Is there a test on the way?** It looks for a sufficient dbt test on that path (coverage).

## Lineage: the upstream walk

The walk ([`lineage.py`](../src/tripwire/lineage.py)) starts at the column reference in the
finding model. It follows the column through the model's CTEs and subqueries (sqlglot scopes of
the qualified tree), then into the relation the column is read from, and on through upstream
models until it hits a stop:

| What the walk sees | Origin kind | Meaning for you |
| --- | --- | --- |
| A source or seed | `source` | Add the test on the source column |
| An expression outside the NULL-preserving allowlist (`COALESCE`, `CASE`, hashes, aggregates, windows, …) | `computed` | The column is produced here; test it in this model |
| A column read from the nullable side of an outer join, after the join | `outer_join` | NULLs are introduced by the join itself; a test cannot cover it in the finding model |
| `WHERE col IS NOT NULL` in the SELECT that reads the column | `guarded_by_filter` | Protected; counts as covered |
| A Python model or a model that did not parse | `not_analyzable` | The walk cannot see inside |
| A relation not in the manifest, or a cycle | `unresolved` | Unknown origin |
| Case 2 only: a SELECT that changes the grain (join, `UNION`, `GROUP BY`, `DISTINCT`, `QUALIFY`, `UNNEST`) | `grain_change` | Uniqueness must be tested here |

The walk continues through bare columns, aliases, renames and the functions in
`null_preserving_functions` (default `UPPER`, `LOWER`, `TRIM`, `LTRIM`, `RTRIM`, plain `CAST`,
`ROUND`, `ABS`, `SUBSTR`). Each of these returns NULL exactly when its input is NULL. `UNION`
branches the walk, so a column can have several origins. Snapshots are walked like models.

```mermaid
flowchart TD
    S["column in finding model"] --> A{"expression around it?"}
    A -->|"bare / alias / allowlisted fn"| B{"read from?"}
    A -->|"other expression"| COMP["origin: computed"]
    B -->|"CTE / subquery"| S2["same column in that scope"] --> A
    B -->|"nullable side of outer join,<br/>after the join"| OJ["origin: outer_join"]
    B -->|"SELECT with WHERE col IS NOT NULL"| G["origin: guarded_by_filter"]
    B -->|"upstream model"| M{"model parsed?"}
    M -->|yes| S3["column in that model"] --> A
    M -->|"no / python"| NA["origin: not_analyzable"]
    B -->|"source or seed"| SRC["origin: source"]
    B -->|"not in manifest"| UN["origin: unresolved"]
    B -->|"UNION"| U["one walk per branch"] --> A
```

Special rules:

- **Join keys.** A column in a join's `ON` is traced into the joined relation. The outer join
  stop applies only to references evaluated after the join (SELECT list, WHERE, windows,
  later joins).
- **Case 5.** The filtered right-table column is traced into the right relation, not stopped
  at the outer join, because it needs a `not_null` there.
- **Case 2.** It uses *grain* mode: only bare columns continue, because `UPPER(id)` can merge
  two keys. The walk stops at the first SELECT that changes the grain. NULL guards and outer
  joins do not matter there.
- **Memoization.** Results per `(node, column, mode)` are cached for the whole scan, so a
  shared staging column is walked once.
- **Why not `sqlglot.lineage()`?** It re-qualifies the SQL on every call and does not expose
  the scope a column is read in, which the outer join and filter stops need.

## Coverage: is there a test on the path?

[`coverage.py`](../src/tripwire/coverage.py) checks each path, from the relation the finding
reads the column from up to the origin, and stops at the first **sufficient** test. Tests on
the finding model itself or downstream of it never count, because they run after the wrong data
is built. Singular tests do not count either, because their intent is not machine-readable.

```mermaid
flowchart LR
    F["fct_orders<br/>(finding model)"] -.->|"tests here<br/>do not count"| F
    F --> I["int_orders_enriched"]
    I --> S["stg_orders"]
    S --> SRC["source shop.orders<br/>(origin)"]
    I -. "1st: test here?" .-> I
    S -. "2nd: test here?" .-> S
    SRC -. "3rd: test here?" .-> SRC
```

| Case | Sufficient test on a path column |
| --- | --- |
| 1, 13, 17, 21, 22, 44, 58 | a `not_null_tests` test (`not_null`, `dbt_expectations.expect_column_values_to_not_be_null`), or a `not_null` / `primary_key` constraint |
| 2 | a `uniqueness_tests` test (`unique`, `dbt_utils.unique_combination_of_columns`, the dbt_expectations uniqueness tests), or a `primary_key` / `unique` constraint, on the "one" side key or a subset of it |
| 5 | a `relationship_tests` test from the left key to the right key, **and** not_null on the filtered right column |

A `WHERE col IS NOT NULL` that stopped the walk (`guarded_by_filter`) also counts as
sufficient. `accepted_values` (which ignores NULL) and `unique` do not prove not-null.

**Weak tests** are recorded, and the walk goes on, because a full test may sit further up:

- `severity: warn`;
- a `where` config, so only part of the rows are tested;
- disabled for the target the manifest was built for;
- a constraint without an enforced contract.

Custom generic tests count once they are listed in `tripwire.yml` (`not_null_tests`,
`uniqueness_tests`, `relationship_tests`).

## Statuses

Coverage is computed per path, combined per column (worst path) and then per finding:

| Status | Meaning | Fails by default |
| --- | --- | --- |
| `covered` | A sufficient test (or a `WHERE col IS NOT NULL`) on every path of every column | no |
| `weakly_covered` | Some path has only weak tests | no (warning) |
| `partially_covered` | The finding needs several tests (several columns, or case 5's two) and only some exist | yes |
| `missing` | The walk reached the origin without a test; the origin is where to add one | yes |
| `exception` | An entry in the exceptions file accepts the finding | no |
| `exception_expired` | The accepting entry is past its `expires` date | yes |
| `exception_orphaned` | An exception entry that matches no failing finding; remove it | no |

```mermaid
stateDiagram-v2
    [*] --> Detected
    Detected --> covered: every path has a sufficient test
    Detected --> weakly_covered: weak tests only on some path
    Detected --> partially_covered: some required tests exist
    Detected --> missing: no test on a path
    partially_covered --> exception: matching entry, valid
    missing --> exception: matching entry, valid
    weakly_covered --> exception: matching entry, valid
    partially_covered --> exception_expired: entry past expires
    missing --> exception_expired: entry past expires
    weakly_covered --> exception_expired: entry past expires
    covered --> [*]
    exception --> [*]
```

`--fail-on` (or `fail_on` in `tripwire.yml`) picks the statuses that fail the scan. A column
with several origins (`UNION`) is as covered as its worst branch.
