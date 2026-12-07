# Case 21: a + b with a nullable operand

In SQL, `a + b` is NULL when either operand is NULL. The query runs without error, but the
row's total quietly turns into NULL instead of a number. Tripwire finds every `+` whose
operands read a numeric (or untyped) column with no NULL guard. It traces each column upstream
to its origin and checks whether a `not_null` test on that path proves the column cannot be
NULL. The same rule code also handles subtraction (see
[case 22](case-22-subtraction-nullable.md)).

## Definition

| | |
| --- | --- |
| Original number | 21 (`MATH_ADD` in the silent killers list) |
| Pattern | `price + discount`, `a + b + c`: an addition with a nullable operand |
| Effect | The whole result is NULL. In the original list's words, the row then drops out of `SUM` without a trace. |

This goes wrong without any error because NULL means "unknown", and unknown plus anything is
still unknown. Nothing fails: the column just holds NULL. Aggregates such as `SUM` skip NULLs,
so the row adds nothing to the total, even though its other operand had a real value.

## Example

| order_id | order_amount | shipping_fee |
| --- | --- | --- |
| 1 | 100 | 10 |
| 2 | 200 | NULL |

```sql
select order_id, order_amount + shipping_fee as gross_amount from orders;
-- then: select sum(gross_amount) from ...
```

| order_id | gross_amount (actual) | gross_amount (intended) |
| --- | --- | --- |
| 1 | 110 | 110 |
| 2 | **NULL** | 200 |

`sum(gross_amount)` returns 110 instead of 310.

## What tripwire detects

The rule visits every `exp.Add` node in the model's qualified tree. For each of its two operands
it collects the **NULL-propagating columns**, meaning the columns whose NULL makes that operand
NULL. To find them it walks down through:

- parentheses and plain `CAST`;
- functions from the NULL-preserving list (`upper`, `lower`, `trim`, `ltrim`, `rtrim`, `cast`,
  `round`, `abs`, `substr`), following their first argument;
- `*`, `/`, integer division, `%`, unary minus, and `||`.

It does not descend into other functions or aggregates, so `sum(amount) + 1` is not reported.

| Expression | Reported columns |
| --- | --- |
| `amount + fee` | `amount`, `fee` |
| `amount + 1` | `amount` |
| `round(amount) + fee`, `cast(amount as int) + 1` | `amount` (and `fee`) |
| `amount * fee + order_id` | `amount`, `fee`, `order_id` (one finding) |
| `amount + fee + order_id` | two findings: `order_id` at the outer `+`, `amount`, `fee` at the inner `+` |
| `amount + fee - order_id` | case 21: `amount`, `fee`; case 22: `order_id` |
| `coalesce(amount, 0) + fee` | `fee` only |

Details:

- **Nested `+` / `-`**: if an operand is itself an addition or subtraction, the rule skips it,
  because that node is reported on its own. Each column therefore appears in exactly one
  finding. Identical findings (the same expression repeated across CTEs) are deduplicated.
- **Guards**: a column is not reported when one of these sits between it and the `+`:
  `COALESCE`, `IFNULL`, `NVL`, `ZEROIFNULL`, `NVL2`, `IFF(col IS NULL, …)` or
  `CASE WHEN col IS NULL …`. A sibling `OR col IS NULL` in the same clause also counts. A guard
  *above* the `+`, as in `coalesce(amount + fee, 0)`, does not count: the addition still returns
  NULL, and the fallback value then replaces the whole sum.
- **Numeric only**: before the rules run, tripwire calls sqlglot `annotate_types` with the
  catalog schema. A column whose type is known and not numeric (dates, strings) is skipped, so
  `order_date + 1` is not reported. A column with an unknown type **is** reported.
- **Date + interval**: if either operand is an `INTERVAL`, the whole node is skipped.
- Literal-only expressions (`1 + 2`) have no columns and are not reported.

Fixture (`fixtures/dbt_fixture/models/intermediate/int_orders_enriched.sql`):

- **U10** (reported): `order_amount + shipping_fee as gross_amount`. Both columns are read from
  `stg_orders`.
- **S09** (must not report): `coalesce(order_amount, 0) + coalesce(shipping_fee, 0)`.
- **S10** (must not report): `order_date + interval 30 day as due_date`.

## How it is detected

```mermaid
flowchart TD
    A["compiled_code from manifest.json"] --> B["parse and qualify (sqlglot)"]
    B --> C["annotate_types with catalog schema"]
    C --> D["rule: every exp.Add node"]
    D --> E{"operand is INTERVAL?"}
    E -- yes --> X["skip node"]
    E -- no --> F["NULL-propagating columns per operand (nested +/- skipped)"]
    F --> G["drop guarded and non-numeric columns"]
    G --> H{"any column left?"}
    H -- no --> X
    H -- yes --> I["Finding: columns with role 'operand'"]
    I --> J["lineage: trace each column to its origin"]
    J --> K["coverage: not_null tests on each path"]
    K --> L["status: covered / weakly_covered / partially_covered / missing / exception"]
```

1. **Finding columns**: each column is recorded with role `operand` and the relation it is read
   from (`ModelContext.relation_of`), following pass-through CTE columns.
2. **Lineage** (`tripwire.lineage`, `null` mode): the column is followed upstream through
   renames and NULL-preserving functions. The walk stops at a source or seed (`source`), at any
   other expression (`computed`), at a read from the nullable side of an outer join
   (`outer_join`), at a `WHERE col IS NOT NULL` (`guarded_by_filter`), or at an `unresolved` /
   `not_analyzable` node. `UNION` gives one origin per branch.
3. **Coverage** (`tripwire.coverage`): each node on the path, starting from the relation the
   column is read from, is checked for a `not_null_tests` test (default `not_null`,
   `dbt_expectations.expect_column_values_to_not_be_null`) or a `not_null` / `primary_key`
   constraint. The first sufficient test stops the walk. A weak test (`severity: warn`, a `where`
   config, disabled for the target, an unenforced constraint) is recorded and the walk goes on.
   A `guarded_by_filter` origin counts as covered. Tests on the finding model or downstream of it
   do not count, and neither do singular tests.
4. **Status**: every operand needs its own test. If all are covered, the finding is `covered`;
   if all are missing, `missing`; if some are missing, `partially_covered`; otherwise
   `weakly_covered`. A matching exception then overrides it to `exception` or
   `exception_expired`. By default `missing`, `partially_covered` and `exception_expired` fail
   the scan.

## Report output

Console row (fixture, `tripwire scan --no-profile`):

```
CASE  MODEL                COLUMN        ROLE     READ FROM   ORIGIN                      STATUS             TEST                                                        FINGERPRINT  SNIPPET
21    int_orders_enriched  order_amount  operand  stg_orders  source orders.amount        partially_covered  missing                                                     2c98f0be     stg_orders.order_amount + stg_orders.shipping_fee
21    int_orders_enriched  shipping_fee  operand  stg_orders  source orders.shipping_fee  partially_covered  weakly_covered: not_null on orders.shipping_fee (disabled)  2c98f0be     stg_orders.order_amount + stg_orders.shipping_fee
```

CSV (`--out report.csv`), one row per column and path:

```
F013,21,int_orders_enriched,stg_orders.order_amount + stg_orders.shipping_fee,order_amount,operand,int_orders_enriched>stg_orders>orders,source.tripwire_fixture.shop.orders,amount,source,missing,partially_covered,,,,2c98f0be,
```

`order_amount` was renamed from `amount` in `stg_orders`, and the walk follows it back to the
source. `shipping_fee` has a `not_null` that is disabled for this target, which is a weak test,
so the finding is `partially_covered`.

## How to fix / cover it

**Fix the SQL** if NULL really means zero:

```sql
coalesce(order_amount, 0) + coalesce(shipping_fee, 0) as gross_amount
```

**Prove the column is never NULL** with a test at the origin. `tripwire suggest` prints one test
for each path whose coverage is `missing` (here only `amount`, because `shipping_fee` is weakly
covered):

```yaml
# models/staging/_sources.yml
sources:
  - name: shop
    tables:
      - name: orders
        columns:
          - name: amount
            data_tests:
              # fixes F013 case 21 int_orders_enriched 2c98f0be
              - not_null
```

**Accept it** with an exception (`tripwire_exceptions.yml`, or the model's
`meta: {tripwire: {exceptions: [...]}}`). `reason` is required:

```yaml
exceptions:
  - case: 21
    model: int_orders_enriched
    column: shipping_fee     # optional
    fingerprint: 2c98f0be    # optional; ties it to this expression
    reason: "shipping_fee is filled by the loader, NULL is impossible"
    expires: 2027-06-30      # optional
```

If an operand's origin is `outer_join` inside the finding model, no upstream test can cover it.
For such findings `suggest` prints an exception entry with an empty `reason` for you to fill in.

## Limitations

- Purely syntactic: an operand that is NULL-free in practice but has no test is still reported.
  Example: a column that is `coalesce`d in an upstream model has origin `computed`, and no test
  is found there.
- Columns with an unknown type (missing from the catalog, or an expression sqlglot cannot type)
  are reported, which may include non-numeric ones.
- Only the guards listed above are recognized. Other functions stop the operand walk, so they
  hide the column rather than guard it (e.g. `greatest(a, 0) + b` reports only `b`).
- A `COALESCE` around the whole sum does not suppress the finding.
- The rule's own NULL-preserving check uses the built-in default list. Only the lineage walk reads
  `null_preserving_functions` from `tripwire.yml`.
- `SUM(a) + SUM(b)` is not reported: aggregates are not descended into.

## References

- Rule: [`c21_add_nullable.py`](../../src/tripwire/rules/c21_add_nullable.py) (shared
  `arithmetic_findings`), [`c22_sub_nullable.py`](../../src/tripwire/rules/c22_sub_nullable.py)
- Helpers: [`helpers.py`](../../src/tripwire/rules/helpers.py),
  [`base.py`](../../src/tripwire/rules/base.py),
  [`rules/__init__.py`](../../src/tripwire/rules/__init__.py) (type annotation),
  [`sqlutil.py`](../../src/tripwire/sqlutil.py)
- Lineage and coverage: [`lineage.py`](../../src/tripwire/lineage.py),
  [`coverage.py`](../../src/tripwire/coverage.py), [`config.py`](../../src/tripwire/config.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py) (`test_c21_*`, `test_c21_c22_*`)
- Fixture: [`int_orders_enriched.sql`](../../fixtures/dbt_fixture/models/intermediate/int_orders_enriched.sql),
  [`stg_orders.sql`](../../fixtures/dbt_fixture/models/staging/stg_orders.sql),
  [`_sources.yml`](../../fixtures/dbt_fixture/models/staging/_sources.yml),
  [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml) (U10, S09, S10)
- Related: [Case 22: a - b with a nullable operand](case-22-subtraction-nullable.md)
- [All cases](../index.md)
