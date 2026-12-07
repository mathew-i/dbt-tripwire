# Case 5: LEFT JOIN with a right-table filter in WHERE

A `LEFT JOIN` keeps every left row, with NULLs in the right table's columns when there is no
match. A `WHERE` condition on a right-table column then runs on those NULLs, evaluates to
UNKNOWN, and drops the unmatched rows. The query still runs and still says `LEFT JOIN`, but it
returns the result of an `INNER JOIN`. Tripwire reports each such `WHERE` predicate, traces the
left join key and the filtered right column upstream, and checks for two dbt tests: a
`relationships` test from the left key to the right key, and a `not_null` test on the filtered
column.

## Definition

| | |
| --- | --- |
| Original number | 5 (`lista-cichych-zabojcow.md`) |
| Area | LEFT JOIN |
| Pattern | `A LEFT JOIN B ON ... WHERE B.col <predicate>` |
| Effect | The LEFT JOIN silently becomes an INNER JOIN: rows of A without a match in B disappear |

Why it is silent: SQL uses three-valued logic. For an unmatched left row every `B` column is
NULL, so `B.status = 'X'`, `B.status <> 'X'`, `B.amount > 0` and even `B.status IS NOT NULL`
are not TRUE, and `WHERE` keeps only TRUE rows. Nothing errors; the row count is simply lower
than the author expected. The filter usually belongs in `ON`, where it restricts which B rows
match instead of which A rows survive.

## Example

`orders`:

| order_id |
| --- |
| 1 |
| 2 |
| 3 |

`payments`:

| payment_id | order_id | payment_method |
| --- | --- | --- |
| 10 | 1 | card |
| 11 | 2 | cash |

```sql
select o.order_id, p.payment_id
from orders o
left join payments p on o.order_id = p.order_id
where p.payment_method = 'card'
```

| Wrong (actual) | | Expected ("all orders, with their card payment if any") | |
| --- | --- | --- | --- |
| order_id | payment_id | order_id | payment_id |
| 1 | 10 | 1 | 10 |
| | | 2 | NULL |
| | | 3 | NULL |

Order 2 is dropped because `'cash' = 'card'` is FALSE; order 3 is dropped because its
`payment_method` is NULL after the join. Moving the condition to `ON` gives the expected result.

## What tripwire detects

The rule ([`c05_left_join_filter.py`](../../src/tripwire/rules/c05_left_join_filter.py)) looks
at every `SELECT` (CTEs and subqueries included) that has a `WHERE`, and at every join in it
whose side is `LEFT` (`LEFT JOIN` and `LEFT OUTER JOIN`). For each top-level `AND` conjunct of
the `WHERE`, it collects the columns of the right relation (matched by the join's alias or
name), without descending into nested subqueries. A conjunct that has at least one such column
is reported, one finding per conjunct and per LEFT JOIN. Any predicate shape counts: `=`, `<>`,
`>`, `IN (...)`, `LIKE`, `IS NOT NULL`, a comparison inside an `OR`, and so on.

A right-table column is **not** counted when:

- it is checked with `col IS NULL`, possibly through parentheses or NULL-preserving functions
  such as `LOWER(col) IS NULL`. This is the anti-join pattern (`WHERE b.id IS NULL`) and is
  intended. `NOT (col IS NULL)` and `col IS NOT NULL` still filter and are reported;
- it is NULL-guarded: inside `COALESCE` / `IFNULL` / `NVL` / `ZEROIFNULL` / `NVL2`,
  `IFF(col IS NULL, ...)`, `CASE WHEN col IS NULL ...`, or next to a sibling `OR col IS NULL`
  (e.g. `(b.status = 'X' or b.status is null)`).

Not reported at all:

- filters in the join's `ON` (the correct place);
- `INNER JOIN`, `FULL JOIN` and `RIGHT JOIN`: only `side == "LEFT"` is checked, so the RIGHT JOIN
  mirror (a filter on the left table) is **not** supported;
- conjuncts that only read the left table (`o.status = 'PAID'`).

Finding columns and roles:

| Role | Column | Reported | Used for |
| --- | --- | --- | --- |
| `join_key_left` | left operand(s) of each `=` / `IS NOT DISTINCT FROM` in the join's `ON` | yes | `relationships` test |
| `filtered_right` | right-table columns in the conjunct | yes | `not_null` test |
| `join_key_right` | right operand(s) of the same equalities | no (`Finding.related`) | target of the `relationships` test |

The snippet is `WHERE <conjunct>`, e.g. `WHERE p.payment_method = 'card'`.

Fixture ([`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml)):

- **U07** (reported): [`fct_order_payments.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_payments.sql),
  `stg_orders o left join stg_payments p on o.order_id = p.order_id where p.payment_method = 'card'`.
- **S04** (`must_not_report`): [`fct_orders_without_refunds.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders_without_refunds.sql),
  `where r.refund_id is null` (anti-join).

Unit tests in [`tests/test_rules.py`](../../tests/test_rules.py) also cover the safe forms
`p.payment_id is null`, `coalesce(p.method, 'none') <> 'card'`,
`(p.method = 'card' or p.method is null)`, a left-only filter, and an `INNER JOIN`.

## How it is detected

1. **Compiled SQL to qualified tree.** Tripwire parses each model's `compiled_code` from
   `manifest.json` with sqlglot and qualifies it with the catalog, so every column carries its
   table alias and resolves to a relation.
2. **Rule matching.** `LeftJoinRightFilter.detect` applies the checks above.
3. **Finding columns.** The left keys are traced as `join_key_left` with the normal outer-join
   stop. The filtered column is traced with `outer_join_stop=False`: it is read after the outer
   join, but the rule needs its origin in the right relation, because that is where a `not_null`
   test would live. The right keys are traced the same way and stored in `Finding.related`.
4. **Lineage.** Each column is walked upstream through models and NULL-preserving expressions to
   its origin (`source`, `computed`, `guarded_by_filter`, ...), recording the path.
5. **Two-part coverage** ([`coverage.py`](../../src/tripwire/coverage.py), `_case_5`):
   - *relationships part*: on the left key's path, a test listed in `relationship_tests`
     (default `relationships: field`) attached to that column whose related node and `field`
     equal a `(node, column)` step on the right key's path;
   - *not_null part*: on the filtered column's path, a test listed in `not_null_tests`
     (default `not_null`, `dbt_expectations.expect_column_values_to_not_be_null`), a
     `not_null` / `primary_key` constraint, or a `WHERE col IS NOT NULL` that stopped the walk.
   Tests on the finding model or downstream do not count. Weak tests (`severity: warn`, a
   `where` config, disabled, unenforced constraint) give `weakly_covered`.
6. **Status.** Both parts covered: `covered`. Both missing: `missing`. One missing and the other
   covered or weak: `partially_covered` (fails). Neither missing but one weak: `weakly_covered`.

Rationale: if every left key exists in the right relation, no left row is unmatched; if the
filtered column is never NULL, the filter only removes rows on real values. Together they
show the LEFT/INNER difference cannot occur on the current data.

```mermaid
flowchart TD
    A["SELECT with WHERE"] --> B{"Join side is LEFT?"}
    B -- no --> X["Not reported"]
    B -- yes --> C["Split WHERE into AND conjuncts"]
    C --> D{"Conjunct reads a right-table column?"}
    D -- no --> X
    D -- yes --> E{"Every such column is 'col IS NULL' or NULL-guarded?"}
    E -- yes --> X
    E -- no --> F["Finding: join_key_left + filtered_right, related join_key_right"]
    F --> G["Lineage: trace all three columns upstream"]
    G --> H{"relationships left key to right key?"}
    G --> I{"not_null on filtered column?"}
    H --> J["combine both parts"]
    I --> J
    J --> K["covered / weakly_covered / partially_covered / missing"]
```

```mermaid
flowchart LR
    L["left key: stg_orders.order_id"] -- "relationships (to, field)" --> R["right key: stg_payments.order_id"]
    N["not_null test"] -. "on" .-> F["filtered: stg_payments.payment_method"]
```

## Report output

From `uv run tripwire scan --no-profile --fail-on none` on the fixture (columns trimmed):

```text
CASE  MODEL               COLUMN          ROLE            READ FROM     ORIGIN                          STATUS             TEST                                                                  FINGERPRINT  SNIPPET
5     fct_order_payments  order_id        join_key_left   stg_orders    source orders.order_id          partially_covered  weakly_covered: relationships on stg_orders.order_id (severity warn)  465eedca     WHERE p.payment_method = 'card'
5     fct_order_payments  payment_method  filtered_right  stg_payments  source payments.payment_method  partially_covered  missing                                                               465eedca     WHERE p.payment_method = 'card'
```

The `relationships` test on `stg_orders.order_id` has `severity: warn`, so that part is weak;
no `not_null` exists on `payment_method`, so the finding is `partially_covered` and fails.

## How to fix / cover it

**Fix the SQL** when the intent is "all left rows": move the filter into `ON`.

```sql
left join {{ ref('stg_payments') }} as p
  on o.order_id = p.order_id
 and p.payment_method = 'card'
```

If an inner join is really meant, write `inner join`: the rule then no longer applies.

**Add the tests** when the data guarantees a match. `tripwire suggest` prints one test per
`missing` path, at the path's origin. For the filtered column it prints `not_null` (fixture):

```yaml
# models/staging/_sources.yml
sources:
  - name: shop
    tables:
      - name: payments
        columns:
          - name: payment_method
            data_tests:
              - not_null
```

For a `missing` left key it prints the first `relationship_tests` entry at the left key's origin,
pointing at the relation the join reads the right key from (shape below; with older dbt versions
there is no `arguments:` level):

```yaml
          - name: order_id
            data_tests:
              - relationships:
                  arguments:
                    to: ref('stg_payments')
                    field: order_id
```

A weak test is not replaced by `suggest`: in the fixture, remove `severity: warn` from the
existing `relationships` test instead.

**Accept it** with an exception (reason required):

```yaml
# tripwire_exceptions.yml
exceptions:
  - case: 5
    model: fct_order_payments
    fingerprint: 465eedca
    reason: "Only card-paid orders are wanted; the LEFT JOIN acts as an inner join on purpose"
```

## Limitations

- RIGHT JOIN (filter on the left table) and FULL JOIN are not checked.
- Only `WHERE` of the same `SELECT` is examined. A filter in an outer query or a downstream
  model on a CTE or model that did the LEFT JOIN, or in `HAVING` / `QUALIFY`, is not reported.
- Right-table columns referenced inside a nested subquery of the `WHERE` are not seen.
- A right-table column under a positive `IS NULL` is always treated as an anti-join check, even
  when the surrounding expression still drops unmatched rows (e.g.
  `case when p.method is null then 0 else 1 end = 1`).
- Right-key tracing uses only `=` / `IS NOT DISTINCT FROM` equalities between two different
  relations in `ON`; a join without such an equality has no `join_key_left`, so its
  `relationships` part stays `missing`.
- Coverage is a data guarantee, not proof of intent: with both tests passing, a filter that
  drops rows on real values still drops them. dbt's `relationships` also ignores NULL left keys,
  which still go unmatched (case 1 reports NULL join keys separately).
- Singular tests are not indexed and never count.

## References

- Rule: [`src/tripwire/rules/c05_left_join_filter.py`](../../src/tripwire/rules/c05_left_join_filter.py)
- Helpers: [`src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py),
  [`src/tripwire/sqlutil.py`](../../src/tripwire/sqlutil.py),
  [`src/tripwire/rules/base.py`](../../src/tripwire/rules/base.py)
- Coverage: [`src/tripwire/coverage.py`](../../src/tripwire/coverage.py),
  [`src/tripwire/config.py`](../../src/tripwire/config.py),
  [`src/tripwire/suggest.py`](../../src/tripwire/suggest.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py),
  [`tests/test_coverage.py`](../../tests/test_coverage.py)
- Fixture: [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml),
  [`fct_order_payments.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_payments.sql),
  [`fct_orders_without_refunds.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders_without_refunds.sql),
  [`_staging.yml`](../../fixtures/dbt_fixture/models/staging/_staging.yml)
- Pattern list: [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md);
  plan: [`tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md)
- All cases: [`../index.md`](../index.md)
