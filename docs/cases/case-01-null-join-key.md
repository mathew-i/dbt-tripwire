# Case 1: NULL in a join key

A join condition `a.key = b.key` never matches a row whose key is NULL, because `NULL = NULL`
is not true. The query runs without errors. An INNER JOIN drops those rows, and a LEFT JOIN
keeps them with every column of the right table set to NULL. Tripwire reports each plain `=`
between two relations in a join's `ON` (or an expanded `USING`) when a key column on either
side has no NULL guard. It traces both key columns upstream and requires a not-null test on
each of them.

## Definition

- **Original number:** 1 in the silent killers list (`lista-cichych-zabojcow.md`, section
  "JOIN i relacje między tabelami").
- **Pattern:** `A.id = B.id` in an INNER or LEFT JOIN where `A.id` or `B.id` can be NULL.
- **Why the error is silent:** under SQL's three-valued logic, `NULL = anything`, including
  `NULL = NULL`, is UNKNOWN. A join keeps only the row pairs where the condition is TRUE, so
  a NULL key matches nothing. Nothing errors and nothing warns. The user just sees fewer
  rows (INNER) or blank dimension columns (LEFT), and totals and counts built on them come
  out too low or land in an "unknown" bucket.
- **DuckDB vs Snowflake:** both engines behave the same here. Both support
  `IS NOT DISTINCT FROM` as a NULL-safe equality. Snowflake also has `EQUAL_NULL(a, b)`.

## Example

`orders`

| order_id | customer_id | amount |
| --- | --- | --- |
| 1 | 10 | 100 |
| 2 | NULL | 50 |
| 3 | 11 | 70 |

`customers`

| customer_id | country |
| --- | --- |
| 10 | PL |
| 11 | DE |
| NULL | XX |

```sql
select c.country, sum(o.amount) as revenue
from orders o
inner join customers c on o.customer_id = c.customer_id
group by c.country
```

Wrong result (what you get): PL 100, DE 70. Total 170. Order 2 has disappeared.

Expected result, if every order must be counted: PL 100, DE 70, plus 50 under an
"unknown customer" bucket. Total 220. With `left join` the 50 comes back under
`country = NULL`, not under `XX`. The NULL row in `customers` never matches either.

## What tripwire detects

Reported (rule `JoinNullKey`, `case = 1`):

- Every `exp.EQ` (plain `=`) in the `ON` of any join (INNER, LEFT, RIGHT, FULL), when its
  two operands read columns of two **different** relations. `USING (col)` is expanded to
  `ON` by sqlglot's `qualify()`, so it is reported too.
- Every `=` in the `ON` is checked on its own, including those under `OR`. Each one gives
  one finding, with the `=` as the snippet.
- The reported columns are the operand's NULL-propagating columns: bare columns, and also
  columns inside parentheses, plain `CAST`, the NULL-preserving allowlist (`upper`, `lower`,
  `trim`, `ltrim`, `rtrim`, `cast`, `round`, `abs`, `substr`), arithmetic and `||`.
  `upper(o.code) = c.code` reports both columns.
- Roles: `key_left` for columns on the side that does not read the joined relation, and
  `key_right` for columns on the side that reads it (`join.this`). Operand order does not
  matter: `c.id = o.id` still gives `c.id` the role `key_right`.

Not reported:

- `IS NOT DISTINCT FROM` (and Snowflake `EQUAL_NULL`). These are not a plain `EQ`.
- A key with a NULL guard between it and the `=`: `COALESCE`, `IFNULL`, `NVL`, `NVL2`,
  `ZEROIFNULL`, `IFF(col IS NULL, …)`, `CASE WHEN col IS NULL …`. Only the guarded side is
  dropped. If both sides are guarded, there is no finding.
- An `=` with a sibling `OR col IS NULL`, for example
  `a.id = b.id or (a.id is null and b.id is null)`.
- A key inside a function that is not NULL-preserving (`md5(a.id) = md5(b.id)`). The column
  is not reported. Only the other side is, if it is bare.
- Equalities whose two sides do not read two different relations: a literal filter like
  `o.status = 'PAID'` in the `ON`, or a self-comparison.
- Correlated predicates in subqueries (`NOT EXISTS (… where o.id = c.id)`), because those
  are not joins.

The rule does **not** look at catalog nullability, upstream filters or tests. Proving that a
key is not NULL is the coverage step's job (see below).

Planted in the fixture (`fixtures/dbt_fixture/expected_findings.yml`):

| ID | Model | Snippet | Expected coverage |
| --- | --- | --- | --- |
| U01 | `fct_orders` | `inner join customers as c on o.customer_id = c.customer_id` | partially_covered |
| U02 | `fct_order_payments` | `left join stg_payments as p on o.order_id = p.order_id` | covered |
| U03 | `fct_orders_without_refunds` | `left join stg_refunds as r on o.order_id = r.order_id` | partially_covered |
| U18 | `fct_shipment_events` | `inner join shipments as s on e.shipment_id = s.shipment_id` | partially_covered |
| U19 | `fct_shipment_labels` | `left join shipment_labels as l on s.tracking_number = l.tracking_number` | partially_covered |

`must_not_report` for case 1:

| ID | Model | Snippet | Why |
| --- | --- | --- | --- |
| S01 | `fct_payment_refund_pairs` | `on p.order_id is not distinct from r.order_id` | Matches NULL keys |
| S02 | `rpt_customers_without_orders_safe` | `not exists (… where o.customer_id = c.customer_id)` | Correlated predicate, not a join |

## How it is detected

1. **Compiled SQL to tree.** Each model's `compiled_code` from `manifest.json` is parsed
   with sqlglot and qualified with `qualify()` against the catalog schema. Every column
   gets its table alias, `SELECT *` is expanded, and `USING` becomes `ON`.
2. **AST matching** (`c01_join_null.py`):
   - For each `exp.Join` in the tree, `join_equalities(join, null_safe=False)` collects the
     `exp.EQ` nodes in its `ON`, without entering subqueries.
   - `join_key_sides` splits each `=` into a left operand and a right operand. If they do not
     read two different relations, it returns `None` and the `=` is skipped.
   - On each side, `null_propagating_columns` collects the columns, and `unguarded` drops the
     ones with a guard (`is_null_guarded`, anchored at the `=`).
   - If at least one column is left, the rule emits a finding.
3. **Finding columns.** `ctx.finding_columns` gives each column its role, the relation it is
   read from (following pass-through CTE columns), and its origins.
4. **Lineage.** The walk follows each key upstream through models until it reaches a
   `source`, a `computed` expression outside the allowlist, an `outer_join` read, or a
   `guarded_by_filter` (`WHERE col IS NOT NULL` in a SELECT the walk passes, the finding
   model included). A key in the `ON` is traced into the joined relation, so it does not
   stop at `outer_join`.
5. **Coverage.** At each node on the path, from the relation the column is read from up to
   the origin, the step looks for a sufficient test: `not_null`,
   `dbt_expectations.expect_column_values_to_not_be_null` (configurable as `not_null_tests`
   in `tripwire.yml`), or a `not_null` / `primary_key` constraint. A `guarded_by_filter`
   origin also counts as covered. A test with `severity: warn`, a `where` config, or one
   disabled for the target, or a constraint without an enforced contract, is weak: it is
   recorded and the walk continues. `accepted_values` and `unique` do not count. Tests on the
   finding model or downstream of it, and singular tests, are ignored.
6. **Status.** Each key needs its own test. If both are covered the finding is `covered`. If
   one is covered and the other missing, it is `partially_covered` (fails). If both are
   missing, it is `missing` (fails). Any other mix with a weak path is `weakly_covered`
   (warning). An entry in `tripwire_exceptions.yml` can then turn a non-covered finding into
   `exception` or `exception_expired`.

```mermaid
flowchart TD
    A["exp.Join in qualified tree"] --> B["Next '=' (exp.EQ) in ON, outside subqueries"]
    B --> C{"Operands read two different relations?"}
    C -- no --> B
    C -- yes --> D["Collect NULL-propagating columns per side"]
    D --> E{"Column guarded? COALESCE / IFNULL / NVL / CASE / OR col IS NULL"}
    E -- "all guarded" --> B
    E -- "some unguarded" --> F["Finding: key_left / key_right columns"]
    F --> G["Lineage: trace each key to its origin"]
    G --> H{"not_null test or IS NOT NULL filter on path?"}
    H -- "both keys" --> I["covered"]
    H -- "one key" --> J["partially_covered"]
    H -- "none" --> K["missing"]
    H -- "weak test only" --> L["weakly_covered"]
```

## Report output

Scan table (real run on the fixture, `--no-profile`):

```text
CASE  MODEL       COLUMN       ROLE       READ FROM            ORIGIN                     STATUS             TEST                                                                                        FINGERPRINT  SNIPPET
1     fct_orders  customer_id  key_left   int_orders_enriched  source orders.customer_id  partially_covered  missing                                                                                     2746701a     o.customer_id = c.customer_id
1     fct_orders  customer_id  key_right  stg_customers        source customers.customer_id  partially_covered  covered: dbt_expectations.expect_column_values_to_not_be_null on stg_customers.customer_id  2746701a     o.customer_id = c.customer_id
```

CSV (`--out report.csv`, one row per column per origin):

```csv
finding_id,case,model,snippet,column,role,path,origin_node,origin_column,origin_kind,coverage_status,status,test_name,test_node,test_column,fingerprint,note
F002,1,fct_orders,o.customer_id = c.customer_id,customer_id,key_left,fct_orders>int_orders_enriched>stg_orders>orders,source.tripwire_fixture.shop.orders,customer_id,source,missing,partially_covered,,,,2746701a,
F002,1,fct_orders,o.customer_id = c.customer_id,customer_id,key_right,fct_orders>stg_customers>customers,source.tripwire_fixture.shop.customers,customer_id,source,covered,partially_covered,dbt_expectations.expect_column_values_to_not_be_null,model.tripwire_fixture.stg_customers,customer_id,2746701a,
```

## How to fix / cover it

**Add a test.** `tripwire suggest` puts a `not_null` at the origin of each key whose path is
`missing`. For U01 that is the source column `orders.customer_id`:

```yaml
sources:
  - name: shop
    tables:
      - name: orders
        columns:
          - name: customer_id
            data_tests:
              # fixes F002 case 1 fct_orders 2746701a
              - not_null
```

Then run `dbt test`. If the new test fails, the data really has NULL keys, and the SQL needs
a fix:

- If NULL keys really should match each other: `on a.id is not distinct from b.id`.
- If NULL keys should be kept but not matched: use `left join` and label the result
  explicitly, e.g. `coalesce(c.country, 'UNKNOWN')`.
- If NULL keys are invalid: filter them upstream (`where customer_id is not null` in staging).
  Tripwire counts that filter as a guard.
- Avoid `coalesce(a.id, -1) = coalesce(b.id, -1)` unless the sentinel can never be a real key.
  It hides the finding, but it also makes every NULL key match every other NULL key.

**Exception.** Use one when NULL keys are intended and the result is correct as written, for
example a LEFT JOIN to an optional dimension where unmatched rows are expected:

```yaml
exceptions:
  - case: 1
    model: fct_orders
    column: customer_id
    fingerprint: 2746701a
    reason: "Guest orders have no customer_id; they are reported under country NULL on purpose"
    owner: data-team
    expires: 2027-06-30
```

## Limitations

- **False positives:** the rule reports every unguarded `=` key, even when the column cannot
  be NULL. Uniqueness, catalog nullability and data are not consulted. The coverage step is
  what clears such findings, so a key without a declared test stays `missing` even when it
  is in fact never NULL.
- A LEFT JOIN where unmatched rows are intended is still reported. Use an exception.
- `coalesce(a.id, -1) = coalesce(b.id, -1)` is treated as safe, but it changes the join's
  meaning (NULLs match each other and can collide with a real `-1`).
- **False negatives:** keys inside functions that are not NULL-preserving (e.g. `md5`,
  `try_cast`, custom UDFs) are not reported. Non-equality join conditions (`<`, `between`,
  `like`) are not checked. A guard counts anywhere between the column and the `=`, so a
  `CASE WHEN col IS NULL …` that still returns NULL is accepted.
- Under `OR`, each `=` is reported separately, so `on a.x = b.x or a.y = b.y` gives two
  findings.
- Coverage counts only declarative tests on the path. Singular tests and tests on the
  finding model or downstream of it do not count. Python models are not analyzable.

## References

- Rule: [`../../src/tripwire/rules/c01_join_null.py`](../../src/tripwire/rules/c01_join_null.py)
- Helpers: [`../../src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py),
  [`../../src/tripwire/sqlutil.py`](../../src/tripwire/sqlutil.py)
- Coverage: [`../../src/tripwire/coverage.py`](../../src/tripwire/coverage.py),
  [`../../src/tripwire/config.py`](../../src/tripwire/config.py)
- Unit tests: [`../../tests/test_rules.py`](../../tests/test_rules.py) (`test_c01_*`)
- Fixture: [`../../fixtures/dbt_fixture/expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml);
  models [`fct_orders.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders.sql),
  [`fct_order_payments.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_payments.sql),
  [`fct_orders_without_refunds.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders_without_refunds.sql),
  [`fct_shipment_events.sql`](../../fixtures/dbt_fixture/models/marts/fct_shipment_events.sql),
  [`fct_shipment_labels.sql`](../../fixtures/dbt_fixture/models/marts/fct_shipment_labels.sql),
  [`fct_payment_refund_pairs.sql`](../../fixtures/dbt_fixture/models/marts/fct_payment_refund_pairs.sql),
  [`rpt_customers_without_orders_safe.sql`](../../fixtures/dbt_fixture/models/marts/rpt_customers_without_orders_safe.sql)
- Original list: [`../../lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md);
  plan: [`../../tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md)
- All cases: [`../index.md`](../index.md)
