# Case 22: a - b with a nullable operand

In SQL, `NULL` minus anything (and anything minus `NULL`) is `NULL`. An expression like
`amount - refund` therefore returns `NULL` as soon as one side is missing, for example
when an order has no refund and the refund comes from a `LEFT JOIN`. The query runs
without errors, but the "net" column is empty for exactly the rows where the answer was
obvious. Tripwire finds every `-` in the compiled SQL whose numeric column operand is not
guarded against `NULL`, traces those columns upstream and checks whether a `not_null`
test proves they can never be `NULL`. The rule reuses the logic of
[case 21 (`a + b`)](case-21-addition-nullable.md); only the operator differs.

## Definition

- **Original number:** 22 (`MATH_SUB` in the original list of silent killers:
  "NULL in the subtrahend", e.g. `revenue - cost`; the margin becomes `NULL` instead of
  the revenue).
- **Pattern:** `a - b` where `a` or `b` is a column that can be `NULL`.
- **Why it is silently wrong:** arithmetic propagates `NULL` instead of failing. No error,
  no warning; downstream `SUM`s simply skip the `NULL` rows, so totals look plausible but
  are too low (or too high), and per-row values are blank.

## Example

`orders`

| order_id | amount |
| --- | --- |
| 1 | 100 |
| 2 | 50 |

`refunds`

| order_id | refund |
| --- | --- |
| 1 | 30 |

```sql
select
    o.order_id,
    o.amount - r.refund as net
from orders as o
left join refunds as r on o.order_id = r.order_id
```

| order_id | net (actual) | net (expected) |
| --- | --- | --- |
| 1 | 70 | 70 |
| 2 | **NULL** | 50 |

Order 2 has no refund, so `r.refund` is `NULL` after the `LEFT JOIN`, and `50 - NULL` is
`NULL`. `sum(net)` returns 70 instead of 120.

## What tripwire detects

Rule: `SubNullable` (`src/tripwire/rules/c22_sub_nullable.py`), which calls
`arithmetic_findings(ctx, 22, exp.Sub)` from the case 21 module. For every `exp.Sub`
node in the model's qualified tree:

- **Operands.** Both sides are examined after removing parentheses. Columns are collected
  through parentheses, plain `CAST`, the default NULL-preserving functions (`upper`,
  `lower`, `trim`, `ltrim`, `rtrim`, `cast`, `round`, `abs`, `substr`), `*`, `/`, `%`,
  unary minus and `||`. So `amount - (fee * 2)` and `amount - abs(fee)` both report
  `fee`. Each column is reported with role `operand`.
- **Nested `+` / `-`.** An operand that is itself an addition or subtraction is skipped
  here; it is reported at its own node. `amount - fee - order_id` gives two case 22
  findings: `amount - fee` (columns `amount`, `fee`) and the outer one (column
  `order_id`). In `amount + fee - order_id`, `amount` and `fee` belong to case 21 and
  case 22 reports only `order_id`.
- **Numeric only.** Before the rules run, the tree is annotated with catalog types
  (sqlglot `annotate_types`). A column typed as non-numeric (date, string) is skipped; a
  column with unknown type is reported. So `order_date - 1` is not reported.
- **Intervals.** If either operand is an `INTERVAL`, the node is skipped
  (`order_date - interval 1 day`).
- **Literals.** Literals are not columns, so `amount - 1` reports only `amount` and
  `1 - 2` reports nothing.
- **Guards.** A column is not reported when, between it and the `-`, it is wrapped in
  `COALESCE`, `IFNULL`, `NVL`, `NVL2`, `ZEROIFNULL`, `IFF(col IS NULL, ...)` or `CASE WHEN col IS NULL ...`, or when the clause has a
  sibling `OR col IS NULL`. Only unguarded operands are listed:
  `coalesce(amount, 0) - fee` reports `fee` only.

Fixture findings (`fixtures/dbt_fixture/expected_findings.yml`):

| Id | Model | Snippet | Columns and origin |
| --- | --- | --- | --- |
| U11 | `fct_orders` | `o.gross_amount - o.discount as net_amount` | `gross_amount`, `discount`: `computed` in `int_orders_enriched` |
| U12 | `fct_order_payments` | `p.payment_amount - p.payment_fee as net_payment` | `payment_amount`, `payment_fee`: `outer_join` in `fct_order_payments` (right side of the `LEFT JOIN` to `stg_payments`) |

`discount` in U11 is `coalesce(discount, 0)` upstream, so it is never `NULL` in fact; the
walk stops at it as `computed` because `COALESCE` is not NULL-preserving. It is a
candidate for an exception (or a `not_null` test, which would pass).

Must not report:

| Id | Model | Snippet | Why |
| --- | --- | --- | --- |
| S11 | `fct_order_payments` | `ifnull(p.payment_amount, 0) - ifnull(p.payment_fee, 0) as net_payment_safe` | Both operands wrapped in `IFNULL` |
| S12 | `int_orders_enriched` | `order_date - interval 1 day as cutoff_date` | Date minus interval |

## How it is detected

```mermaid
flowchart TD
    A["manifest.json + catalog.json"] --> B["Parse and qualify compiled SQL (sqlglot)"]
    B --> C["annotate_types with catalog column types"]
    C --> D["Find every a - b node (exp.Sub)"]
    D --> E{"Operand is INTERVAL?"}
    E -- yes --> X["Skip node"]
    E -- no --> F["Collect operand columns, skip nested + / -"]
    F --> G{"Guarded or non-numeric?"}
    G -- yes --> Y["Drop column"]
    G -- no --> H["Finding, role operand"]
    H --> I["Lineage: walk each column upstream to its origin"]
    I --> J["Coverage: look for not_null on the path"]
    J --> K["Status: covered, weakly_covered, partially_covered, missing, exception"]
```

Lineage (`src/tripwire/lineage.py`) stops at a source or seed (`source`), a non
NULL-preserving expression (`computed`), the nullable side of an outer join
(`outer_join`), a `WHERE col IS NOT NULL` (`guarded_by_filter`), or an unparseable or
unknown relation. Coverage (`src/tripwire/coverage.py`) checks each node on the path,
from the relation the column is read from up to the origin. Sufficient for case 22: a
`not_null_tests` test (default `not_null`,
`dbt_expectations.expect_column_values_to_not_be_null`) or a `not_null` / `primary_key`
constraint. `accepted_values` and `unique` are not enough. Tests with `severity: warn`, a
`where` config or disabled for the target are weak. Tests on the finding model itself do
not count. With two operands, one covered and one missing gives `partially_covered`.

## Report output

From `tripwire scan --no-profile --fail-on none` on the fixture (columns trimmed):

```text
CASE  MODEL               COLUMN          ROLE     READ FROM            ORIGIN                                         STATUS   FINGERPRINT  SNIPPET
22    fct_order_payments  payment_amount  operand  stg_payments         outer_join fct_order_payments.payment_amount   missing  e0fc42b6     p.payment_amount - p.payment_fee
22    fct_order_payments  payment_fee     operand  stg_payments         outer_join fct_order_payments.payment_fee      missing  e0fc42b6     p.payment_amount - p.payment_fee
22    fct_orders          gross_amount    operand  int_orders_enriched  computed int_orders_enriched.gross_amount      missing  a95db2a0     o.gross_amount - o.discount
22    fct_orders          discount        operand  int_orders_enriched  computed int_orders_enriched.discount          missing  a95db2a0     o.gross_amount - o.discount
```

One finding has one row per column; both rows share the finding's fingerprint.

## How to fix / cover it

1. **Fix the SQL** when `NULL` means zero:
   `coalesce(o.amount, 0) - coalesce(r.refund, 0) as net`. The finding disappears.
2. **Add a test** at the origin when the column must never be `NULL`. `tripwire suggest`
   prints it, e.g. for U11:

   ```yaml
   # models/intermediate/int_orders_enriched.yml  (new file)
   version: 2
   models:
     - name: int_orders_enriched
       columns:
         - name: discount
           data_tests:
             # fixes F015 case 22 fct_orders a95db2a0
             - not_null
   ```

3. **Accept it with an exception** in `tripwire_exceptions.yml` (or model `meta`):

   ```yaml
   exceptions:
     - case: 22
       model: fct_orders
       column: discount
       reason: "discount is coalesce(discount, 0) in int_orders_enriched"
       expires: 2027-06-30   # optional
   ```

**Outer-join origin (untestable).** For U12 the operands are read from the nullable side
of the `LEFT JOIN` inside `fct_order_payments` itself. No upstream test can prove they are
not `NULL` (an order without payments always yields `NULL`), and tests on the finding
model do not count. `suggest` therefore prints an exception entry with an empty reason,
which the scan refuses until someone fills it in, or the SQL is fixed with `COALESCE`:

```yaml
# tripwire_exceptions.yml
exceptions:
  # F014 case 22 fct_order_payments:
  #   p.payment_amount - p.payment_fee
  #   payment_amount: read from the nullable side of an outer join in fct_order_payments; no test upstream proves it is not NULL
  #   payment_fee: read from the nullable side of an outer join in fct_order_payments; no test upstream proves it is not NULL
  - case: 22
    model: fct_order_payments
    fingerprint: e0fc42b6
    reason: ''
```

## Limitations

- **Guards above the `-` do not count.** `coalesce(amount - fee, 0)` is still reported:
  only guards between a column and the subtraction are recognised.
- **Value-level facts are invisible.** Columns computed with `COALESCE` upstream (U11's
  `discount`) stop the walk as `computed` and are reported; an exception or a passing
  `not_null` test settles them.
- **Functions outside the default NULL-preserving list** hide their arguments:
  `amount - greatest(fee, 0)` reports only `amount`. The operand list uses the built-in
  defaults, not `null_preserving_functions` from `tripwire.yml` (that setting drives the
  lineage walk).
- **Unknown types are reported.** Without a catalog type the operand is assumed numeric,
  so a date column missing from `catalog.json` can give a false positive.
- **No data is read.** A column that is never `NULL` in practice is still reported until a
  test, guard or exception says so. Singular tests are not counted.

## References

- Rule: [`c22_sub_nullable.py`](../../src/tripwire/rules/c22_sub_nullable.py),
  shared logic in [`c21_add_nullable.py`](../../src/tripwire/rules/c21_add_nullable.py),
  guards in [`helpers.py`](../../src/tripwire/rules/helpers.py),
  type annotation in [`rules/__init__.py`](../../src/tripwire/rules/__init__.py)
- Lineage: [`lineage.py`](../../src/tripwire/lineage.py); coverage:
  [`coverage.py`](../../src/tripwire/coverage.py); suggest:
  [`suggest.py`](../../src/tripwire/suggest.py); exceptions:
  [`exceptions.py`](../../src/tripwire/exceptions.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py) (`test_c21_c22_*`),
  [`tests/test_rules_fixture.py`](../../tests/test_rules_fixture.py)
- Fixture: [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml),
  [`fct_orders.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders.sql),
  [`fct_order_payments.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_payments.sql),
  [`int_orders_enriched.sql`](../../fixtures/dbt_fixture/models/intermediate/int_orders_enriched.sql)
- Related: [Case 21: a + b with a nullable operand](case-21-addition-nullable.md);
  [all cases](../index.md)
