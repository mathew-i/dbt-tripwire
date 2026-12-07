# Case 17: col <> 'X' on a nullable column

A filter such as `WHERE status <> 'CANCELLED'` is meant to drop the cancelled rows only. When
`status` can be NULL it also drops every row with a NULL status, because `NULL <> 'CANCELLED'`
is UNKNOWN, not TRUE. The query runs and returns plausible numbers, just fewer rows than
intended. Tripwire finds these negated comparisons against literals in filter clauses, traces
the filtered column upstream and reports the finding unless a `not_null` test (or an
`IS NOT NULL` filter) on the column's path proves that NULL cannot reach it.

## Definition

| | |
| --- | --- |
| Original number | 17 (`lista-cichych-zabojcow.md`, group FILTER: "NULL in the filtered column") |
| Pattern | `col <> 'X'`, `col != 'X'`, `NOT (col = 'X')`, `col NOT IN ('X', 'Y')` in a filter |
| Why silently wrong | SQL uses three-valued logic: a comparison with NULL is UNKNOWN, and `WHERE` / `HAVING` / `QUALIFY` / `ON` keep only TRUE rows. "Not X" silently becomes "known and not X". |

## Example

`orders`:

| order_id | status    |
| -------- | --------- |
| 1        | PAID      |
| 2        | CANCELLED |
| 3        | NULL      |

```sql
select order_id from orders where status <> 'CANCELLED'
```

| | Rows |
| --- | --- |
| Returned | 1 |
| Expected ("everything that is not cancelled") | 1, 3 |

Order 3 disappears without an error. `status NOT IN ('CANCELLED', 'RETURNED')` and
`NOT (status = 'CANCELLED')` behave the same way.

## What tripwire detects

The rule ([`c17_neq_nullable.py`](../../src/tripwire/rules/c17_neq_nullable.py)) looks at every
`exp.NEQ` and `exp.Not` node in the qualified tree and reports it when all of these hold:

- **Shape**, with exactly one side a literal (string, number, boolean; a sign or a `CAST`
  around the literal is allowed):
  - `col <> 'X'` and `col != 'X'` (both parse to `NEQ`);
  - `NOT (col = 'X')`;
  - `col NOT IN ('X', 'Y')` with a list of literals only.
- **Clause**: the node sits in `WHERE`, `HAVING`, `QUALIFY` or a join's `ON`. The upward search
  stops at a query, subquery, alias or window, so a comparison in the SELECT list
  (`status <> 'X' as flag`) is not reported. A `CASE` inside a `WHERE` is not a boundary, so a
  `CASE WHEN col <> 'X' …` there is reported.
- **Column**: the columns whose NULL makes the operand NULL, found through parentheses, plain
  `CAST`, NULL-preserving functions (`UPPER`, `TRIM`, …, configurable), arithmetic and `||`.
  `upper(status) != 'CANCELLED'` reports `status`. Each such column without a NULL guard becomes
  a finding column with role `filtered`.

Not reported (safe or out of scope):

| Form | Why |
| --- | --- |
| `(col <> 'X' or col is null)` | sibling `OR col IS NULL` in the same clause is a guard |
| `coalesce(col, '') <> 'X'` | `COALESCE` / `IFNULL` / `NVL` / `ZEROIFNULL` / `NVL2`, `IFF(col IS NULL, …)`, `CASE WHEN col IS NULL …` between the column and the comparison are guards |
| `col is distinct from 'X'` | parses to `NullSafeNEQ`, which the rule does not match |
| `col = 'PAID'` | positive comparison, NULL is excluded as intended |
| `col <> other_col` | no literal side |
| `col <> ALL (subquery)`, `col NOT IN (subquery)` | case 13 |
| `select col <> 'X' as flag` | not a filter clause |

Fixture ([`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml)):

| id | Model | Snippet | Expected |
| --- | --- | --- | --- |
| U09 | [`int_orders_enriched`](../../fixtures/dbt_fixture/models/intermediate/int_orders_enriched.sql) | `status <> 'CANCELLED'` | reported, `missing` (`accepted_values` on `stg_orders.status` ignores NULL) |
| S07 | `int_orders_enriched` | `(coupon_code <> 'TEST' or coupon_code is null)` | must not report: `OR col IS NULL` keeps NULL rows |
| S08 | [`fct_payment_refund_pairs`](../../fixtures/dbt_fixture/models/marts/fct_payment_refund_pairs.sql) | `coalesce(r.reason, '') <> 'fraud'` | must not report: column wrapped in `COALESCE` |

## How it is detected

1. **Compiled SQL → qualified tree.** Tripwire reads each model's compiled SQL from
   `manifest.json`, parses it with sqlglot and qualifies every column with its relation using
   the catalog schema.
2. **Rule.** `NeqOnNullable.detect` applies the checks above. The rule does not look at catalog
   nullability: every unguarded filtered column is a candidate, and coverage decides.
3. **Finding columns.** Each unguarded column becomes a `FindingColumn(column, relation,
   role="filtered")`; `relation` is the node the column is read from (`stg_orders` in U09).
4. **Lineage** ([`lineage.py`](../../src/tripwire/lineage.py), `null` mode). The column is walked
   upstream through renames and NULL-preserving functions (U09: `upper(status)` in `stg_orders`
   continues to `source orders.status`). It stops at a source or seed (`source`), a computed
   expression (`computed`), the nullable side of an outer join (`outer_join`), or a SELECT with a
   top-level `WHERE … AND col IS NOT NULL` (`guarded_by_filter`), which includes the finding's
   own SELECT.
5. **Coverage** ([`coverage.py`](../../src/tripwire/coverage.py)). On every node of each path,
   from the relation read up to the origin, tripwire looks for a `not_null_tests` test
   (`not_null`, `dbt_expectations.expect_column_values_to_not_be_null` by default) or a
   `not_null` / `primary_key` constraint. The first sufficient one covers the path; weak ones
   (`severity: warn`, a `where` config, disabled, unenforced constraint) are recorded and the
   walk goes on. `guarded_by_filter` counts as covered (test name `IS NOT NULL filter`).
   `accepted_values` and `unique` do not count: they ignore NULL.
6. **Status.** Per finding: `covered`, `weakly_covered`, `partially_covered` (several filtered
   columns, only some covered) or `missing`; then a matching exception turns it into
   `exception` / `exception_expired`.

```mermaid
flowchart TD
    A["NEQ or NOT node in the tree"] --> B{"Shape: col <> lit, NOT (col = lit), col NOT IN (literals)?"}
    B -- no --> X["not reported"]
    B -- yes --> C{"Inside WHERE, HAVING, QUALIFY or JOIN ON?"}
    C -- no --> X
    C -- yes --> D["Collect NULL-propagating columns of the operand"]
    D --> E{"Column guarded? COALESCE etc. or OR col IS NULL"}
    E -- "all guarded" --> X
    E -- "some unguarded" --> F["Finding, role filtered"]
    F --> G["Lineage walk, null mode"]
    G --> H{"not_null test or constraint on path, or guarded_by_filter?"}
    H -- "every path" --> I["covered"]
    H -- "only weak tests" --> J["weakly_covered"]
    H -- "no test on a path" --> K["missing or partially_covered"]
    K --> L{"Exception matches?"}
    L -- yes --> M["exception or exception_expired"]
    L -- no --> N["fails the scan"]
```

## Report output

From `tripwire scan --no-profile --fail-on none` on the fixture (columns trimmed):

| CASE | MODEL | COLUMN | ROLE | READ FROM | ORIGIN | STATUS | TEST | FINGERPRINT | SNIPPET |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 17 | int_orders_enriched | status | filtered | stg_orders | source orders.status | missing | missing | 569a7eb5 | `stg_orders.status <> 'CANCELLED'` |

The snippet is rendered from the qualified tree, so the column carries its relation.

## How to fix / cover it

Make the intent explicit in the SQL:

```sql
where status is distinct from 'CANCELLED'          -- keeps NULL
where (status <> 'CANCELLED' or status is null)    -- keeps NULL
where coalesce(status, '') <> 'CANCELLED'          -- keeps NULL
```

Or, if NULL must never happen, prove it with a test. `tripwire suggest` puts the test at the
origin of the uncovered path (here the source column):

```yaml
sources:
  - name: shop
    tables:
      - name: orders
        columns:
          - name: status
            data_tests:
              # fixes F012 case 17 int_orders_enriched 569a7eb5
              - not_null
```

A `not_null` on `stg_orders.status` would cover it too; any node on the path counts. Custom
generic tests can be added to `not_null_tests` in `tripwire.yml`.

Or accept it in `tripwire_exceptions.yml` (or in the model's `meta.tripwire.exceptions`):

```yaml
exceptions:
  - case: 17
    model: int_orders_enriched
    column: status
    fingerprint: "569a7eb5"   # optional; ties the exception to this expression
    reason: "NULL status rows are test orders and must be dropped"
    owner: data-team          # optional
    expires: 2027-06-30       # optional
```

## Limitations

- The rule does not read nullability from the catalog; a column that is NOT NULL in the
  warehouse but has no test or constraint on its path is reported as `missing`.
- Only comparisons against literals. `col <> other_col`, `col <> (select …)` and parameters are
  not reported.
- `NOT IN` is reported only for a list made entirely of literals; subquery forms belong to
  case 13.
- A guard must be a sibling `OR col IS NULL` in the same clause or a guard function between the
  column and the comparison. A NULL check elsewhere (e.g. an earlier CTE, unless it is a
  top-level `WHERE col IS NOT NULL` the lineage walk passes) is not recognised.
- A `CASE WHEN col <> 'X' …` inside a filter is reported even when its `ELSE` handles NULL.
- When the column comes from the nullable side of an outer join (`outer_join` origin), no
  upstream test can cover it: fix the SQL or add an exception.
- Intentional exclusion of NULL looks the same as accidental; record it with an exception.

## References

- Rule: [`src/tripwire/rules/c17_neq_nullable.py`](../../src/tripwire/rules/c17_neq_nullable.py)
- Helpers (guards, NULL-propagating columns): [`src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py)
- Finding types: [`src/tripwire/rules/base.py`](../../src/tripwire/rules/base.py)
- Lineage: [`src/tripwire/lineage.py`](../../src/tripwire/lineage.py)
- Coverage: [`src/tripwire/coverage.py`](../../src/tripwire/coverage.py), test names in [`src/tripwire/config.py`](../../src/tripwire/config.py)
- Exceptions: [`src/tripwire/exceptions.py`](../../src/tripwire/exceptions.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py) (`test_c17_*`)
- Fixture: [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml),
  [`int_orders_enriched.sql`](../../fixtures/dbt_fixture/models/intermediate/int_orders_enriched.sql),
  [`stg_orders.sql`](../../fixtures/dbt_fixture/models/staging/stg_orders.sql),
  [`fct_payment_refund_pairs.sql`](../../fixtures/dbt_fixture/models/marts/fct_payment_refund_pairs.sql)
- Original list: [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md), plan: [`tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md)
- All cases: [`../index.md`](../index.md)
