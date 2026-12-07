# Case 13: NOT IN (subquery) with NULLs in the subquery

`x NOT IN (SELECT y FROM b)` is the usual way to write "rows of A that have no match in B".
If a single `y` in the subquery is NULL, the predicate is never TRUE and the query returns no
rows. It does not fail. Tripwire reports every `NOT IN (subquery)` whose projected column can be
NULL and is not filtered with `IS NOT NULL` inside the subquery. It then traces that column
upstream and checks for a `not_null` test on its path.

## Definition

- **Original number:** 13 in the silent killers list (`lista-cichych-zabojcow.md`, row
  "NOT IN | NULL w podzapytaniu").
- **Pattern:** `WHERE id NOT IN (SELECT id FROM b)` where `b.id` is nullable.
- **Why it is silently wrong:** SQL uses three-valued logic. `x NOT IN (v1, v2, NULL)` means
  `x <> v1 AND x <> v2 AND x <> NULL`. `x <> NULL` is UNKNOWN, so the whole conjunction is
  never TRUE. At best it is FALSE (when `x` equals some value) and otherwise UNKNOWN. `WHERE`
  keeps only TRUE rows, so the result is empty. The query is valid, runs, and returns 0 rows,
  which can look like "every customer has ordered".

## Example

```text
customers            orders
customer_id          order_id | customer_id
-----------          ---------+------------
1                    10       | 1
2                    11       | NULL      <- e.g. a guest checkout
3
```

```sql
select customer_id
from customers
where customer_id not in (select customer_id from orders)
```

| Expected (customers without orders) | Actual |
| ----------------------------------- | ------ |
| 2, 3                                | (no rows) |

For customer 2 the predicate is `2 <> 1 AND 2 <> NULL`, which is `TRUE AND UNKNOWN`, which is
UNKNOWN. That row is dropped, and so is every other row.

## What tripwire detects

**Matched shapes** (anywhere in the model, including CTEs and nested subqueries):

- `NOT x IN (SELECT …)`: the parsed and qualified form of `x NOT IN (SELECT …)`. Parentheses
  around the `IN` or the subquery are allowed.
- `x <> ALL (SELECT …)`: the form sqlglot's Snowflake `qualify()` produces for the same SQL.
  A hand-written `<> ALL` / `!= ALL` is matched too.

**Reported column:** the **subquery's first projected column**, with role `subquery_column`.
The outer column (`x`) is not reported. If the subquery is a `UNION`, each branch's first
projection is checked separately. If the projection is an expression, the columns that
propagate NULL through it are reported: bare columns, plain `CAST`, NULL-preserving functions
(`upper`, `trim`, …), arithmetic and `||`. The column's `relation` is the node it is read from,
following pass-through CTEs. In the fixture that is `stg_orders`, not the finding model.

**Not reported (safe forms):**

| Form | Why it is skipped |
| ---- | ----------------- |
| `… NOT IN (SELECT c FROM b WHERE c IS NOT NULL)` | A top-level `AND` conjunct of the subquery's `WHERE` is `c IS NOT NULL` (NULL-preserving wrappers allowed) |
| `NOT EXISTS (SELECT 1 FROM b WHERE b.c = a.c)` | Not an `IN`; NOT EXISTS is not affected by NULLs |
| `status NOT IN ('A', 'B')` | Literal list, no subquery (this shape belongs to case 17) |
| `NOT IN (SELECT COALESCE(c, -1) FROM b)` | The projection has no NULL-propagating column (`COALESCE`/`IFNULL`/`NVL` etc. stop the search) |

**Fixture examples** (`fixtures/dbt_fixture/expected_findings.yml`):

- `U08`, must report: `rpt_customers_without_orders`,
  `where customer_id not in (select customer_id from {{ ref('stg_orders') }})`. Column
  `customer_id`, relation `stg_orders`, role `subquery_column`, origin
  `source.tripwire_fixture.shop.orders.customer_id`, coverage `missing`.
- `S05`, must not report: `rpt_customers_without_orders_safe`, `not exists (…)`.
- `S06`, must not report: the same model,
  `c.customer_id not in (select customer_id … where customer_id is not null)`.

## How it is detected

1. **Compiled SQL.** `compiled_code` from `manifest.json` is parsed with the target dialect.
2. **Qualified tree.** `tripwire.parsing` normalizes identifiers and runs `qualify()` against
   the `catalog.json` schema. The raw tree is kept next to it, but this rule runs only on the
   **qualified** tree (`ctx.tree`). That is why it accepts both shapes. In DuckDB the qualified
   tree keeps `Not(In(query=…))`. In Snowflake, `qualify()` rewrites it to `NEQ(x, All(subquery))`
   (the snippet then reads `… <> ALL (SELECT …)`).
3. **Rule matching** (`NotInSubquery.detect`). The rule walks every `exp.Not` and `exp.NEQ`
   node, extracts the subquery, and splits a set operation into its SELECT branches. For each
   branch it takes the first projection (alias removed) and collects its NULL-propagating
   columns. It drops columns that have a NULL guard or an `IS NOT NULL` conjunct in that
   SELECT's `WHERE`.
4. **Finding columns.** If any columns remain, there is one finding per `NOT IN` node. Its
   columns get role `subquery_column`, and the snippet is the node rendered from the qualified
   tree.
5. **Lineage.** Each column is walked upstream in `null` mode (`tripwire.lineage`) to a
   `source`, a `computed` expression, an `outer_join` read, or a `guarded_by_filter` stop
   (`WHERE col IS NOT NULL` in an upstream SELECT).
6. **Coverage.** At each node on the path, tripwire looks for a test from `not_null_tests`
   (default `not_null`, `dbt_expectations.expect_column_values_to_not_be_null`) or a `not_null` /
   `primary_key` constraint. A `guarded_by_filter` stop also counts as sufficient. Tests with
   `severity: warn`, a `where` config, and the like are weak.
7. **Status.** The finding is `covered`, `weakly_covered`, `partially_covered` (several columns,
   only some covered) or `missing`. A matching exception sets it to `exception` or
   `exception_expired`.

```mermaid
flowchart TD
    A["Node in qualified tree"] --> B{"NOT x IN (subquery) or x <> ALL (subquery)?"}
    B -- no --> Z["Skip"]
    B -- yes --> C["For each SELECT branch of the subquery"]
    C --> D["First projection: NULL-propagating columns"]
    D --> E{"Column NULL-guarded, e.g. COALESCE?"}
    E -- yes --> Z
    E -- no --> F{"Subquery WHERE has col IS NOT NULL conjunct?"}
    F -- yes --> Z
    F -- no --> G["Finding column, role subquery_column"]
    G --> H["Lineage: walk upstream to origin"]
    H --> I{"not_null test, constraint or IS NOT NULL filter on path?"}
    I -- sufficient --> J["covered"]
    I -- "weak only" --> K["weakly_covered"]
    I -- none --> L["missing"]
```

## Report output

Console row from `tripwire scan --no-profile` on the fixture (shortened):

```text
CASE  MODEL                         COLUMN       ROLE             READ FROM   ORIGIN                    STATUS   TEST     FINGERPRINT  SNIPPET
13    rpt_customers_without_orders  customer_id  subquery_column  stg_orders  source orders.customer_id  missing  missing  e1beab50     NOT stg_customers.customer_id IN (SELECT stg_orders.customer_id AS ...
```

CSV (`--out report.csv`):

```text
F011,13,rpt_customers_without_orders,NOT stg_customers.customer_id IN (SELECT stg_orders.customer_id AS customer_id FROM fixture.main.stg_orders AS stg_orders),customer_id,subquery_column,rpt_customers_without_orders>stg_orders>orders,source.tripwire_fixture.shop.orders,customer_id,source,missing,missing,,,,e1beab50,
```

## How to fix / cover it

**Fix the SQL** (preferred). Use `NOT EXISTS`:

```sql
where not exists (
    select 1 from {{ ref('stg_orders') }} as o
    where o.customer_id = c.customer_id
)
```

or filter NULLs out inside the subquery:

```sql
where c.customer_id not in (
    select customer_id from {{ ref('stg_orders') }}
    where customer_id is not null
)
```

**Cover it with a test.** `tripwire suggest` puts a `not_null` test at the origin of the path.
For the fixture that is the source column:

```yaml
# models/staging/_sources.yml
sources:
  - name: shop
    tables:
      - name: orders
        columns:
          - name: customer_id
            data_tests:
              # fixes F011 case 13 rpt_customers_without_orders e1beab50
              - not_null
```

A test anywhere on the path (for example on `stg_orders.customer_id`) also counts, as long as
it is not weak (`severity: warn`, `where`, …).

**Accept it** in `tripwire_exceptions.yml`. `reason` is required:

```yaml
exceptions:
  - case: 13
    model: rpt_customers_without_orders
    fingerprint: "e1beab50"
    reason: "orders.customer_id is NOT NULL in the source system"
    owner: data-team
    expires: 2027-06-30
```

## Limitations

- Only the **first** projection of each subquery branch is checked. For a multi-column
  `(a, b) NOT IN (SELECT a, b …)`, the second column is not checked.
- The `IS NOT NULL` guard is recognized only as a top-level `AND` conjunct of the subquery's
  own `WHERE`. A guard in `HAVING`, in a join condition, under `OR`, or in a CTE the subquery
  reads from does not stop the finding. An upstream model filter is still picked up by lineage
  as `guarded_by_filter`, which makes the finding `covered`.
- The outer column `x` is not checked. A NULL `x` drops that row too, but only that row.
- There is no data profiling for this case. A column that holds no NULLs but has no test is
  still `missing`.
- `NOT IN` in any clause is matched, not only in `WHERE` (for example `CASE WHEN x NOT IN
  (SELECT …)` in the SELECT list). In a projection the effect is a NULL/FALSE value, not an
  empty result.
- `ANY`/`SOME` forms other than `<> ALL`, and anti-joins written as `LEFT JOIN … IS NULL`, are
  not part of this rule.
- Models that do not parse or qualify (Python models, unresolved columns) are listed as
  not analyzable and are not checked.

## References

- Rule: [`src/tripwire/rules/c13_not_in_subquery.py`](../../src/tripwire/rules/c13_not_in_subquery.py)
- Helpers: [`src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py),
  [`src/tripwire/rules/base.py`](../../src/tripwire/rules/base.py)
- Parsing and qualification: [`src/tripwire/parsing.py`](../../src/tripwire/parsing.py)
- Lineage: [`src/tripwire/lineage.py`](../../src/tripwire/lineage.py)
- Coverage: [`src/tripwire/coverage.py`](../../src/tripwire/coverage.py),
  [`src/tripwire/config.py`](../../src/tripwire/config.py) (`DEFAULT_NOT_NULL_TESTS`)
- Exceptions: [`src/tripwire/exceptions.py`](../../src/tripwire/exceptions.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py) (`test_c13_*`),
  [`tests/test_rules_fixture.py`](../../tests/test_rules_fixture.py)
- Fixture models:
  [`rpt_customers_without_orders.sql`](../../fixtures/dbt_fixture/models/marts/rpt_customers_without_orders.sql),
  [`rpt_customers_without_orders_safe.sql`](../../fixtures/dbt_fixture/models/marts/rpt_customers_without_orders_safe.sql),
  [`stg_orders.sql`](../../fixtures/dbt_fixture/models/staging/stg_orders.sql)
- Expected findings: [`fixtures/dbt_fixture/expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml) (U08, S05, S06)
- Plan and original list: [`tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md),
  [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md)
- All cases: [`../index.md`](../index.md)
