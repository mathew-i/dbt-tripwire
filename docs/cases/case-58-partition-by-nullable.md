# Case 58: PARTITION BY on a nullable column

A window function partitioned by a column that can be NULL puts every NULL row into one shared
partition. The query runs without errors, but rows that have nothing in common are ranked,
deduplicated or summed together. Tripwire reports every window whose `PARTITION BY` reads an
unguarded column, traces that column upstream and checks whether a `not_null` test on the
path guarantees that the NULL partition cannot exist.

## Definition

| | |
| --- | --- |
| Original number | 58 (list of silent killers, section WINDOW) |
| Pattern | `<window function> OVER (PARTITION BY col ...)` where `col` can be NULL |
| Effect | All NULLs form one common partition |

Window functions treat NULL as a partition value: unlike `=` in a join, `PARTITION BY` groups
all NULL keys together. This is silently wrong because the result looks plausible:

- `ROW_NUMBER() ... = 1` deduplication keeps one row for all NULL keys together, so all
  but one of the unrelated "unknown customer" rows vanish;
- running sums (`SUM(...) OVER (PARTITION BY ... ORDER BY ...)`) and `LAG` / `LEAD` mix rows
  of different, unidentified entities into one sequence;
- ranks and counts per partition (`COUNT(*) OVER`, `RANK()`) are inflated for the NULL group.

## Example

`orders`:

| order_id | customer_id | order_date |
| --- | --- | --- |
| 1 | 10 | 2026-01-01 |
| 2 | 10 | 2026-01-05 |
| 3 | NULL | 2026-01-02 |
| 4 | NULL | 2026-01-03 |
| 5 | NULL | 2026-01-04 |

"Latest order per customer":

```sql
select *
from orders
qualify row_number() over (partition by customer_id order by order_date desc) = 1
```

| Result | Rows |
| --- | --- |
| Returned | order 2 (customer 10), order 5 (the single "NULL customer") |
| Expected | order 2, and orders 3, 4, 5 kept (or explicitly excluded): they are not the same customer |

Orders 3 and 4 disappear without any error. A running sum per customer has the same problem:
orders 3, 4 and 5 are accumulated as if they belonged to one customer.

## What tripwire detects

The rule (`PartitionNullable`) walks the whole qualified tree of a model and looks at every
`exp.Window` node, so windows in the `SELECT` list, in `QUALIFY`, in CTEs and in subqueries all
count. A window without `PARTITION BY` is ignored.

For each partition expression it collects the columns whose NULL makes the expression NULL
(`null_propagating_columns`): a bare column, and columns under parentheses, plain `CAST`, the
NULL-preserving functions (`upper`, `lower`, `trim`, `ltrim`, `rtrim`, `cast`, `round`, `abs`,
`substr`), arithmetic and `||`. Other functions (for example `date_trunc`) and literals stop
the search, so their columns are not reported.

A column is dropped when it is guarded between the column and the window
(`unguarded(..., window)`): wrapped in `COALESCE` (also `IFNULL` / `NVL`, which parse to it),
`ZEROIFNULL`, `NVL2`, `IFF(col IS NULL, ...)` or `CASE WHEN col IS NULL ... END`.

One finding is produced per window, with every unguarded partition column as a column with the
role `partition`, and the snippet `PARTITION BY <all partition expressions>`. The rule does not
look at catalog nullability: every unguarded column is reported, and coverage decides whether
NULL is possible.

Fixture (`fixtures/dbt_fixture/expected_findings.yml`):

| Id | Model | Expression | Expected |
| --- | --- | --- | --- |
| U15 | `fct_orders` | `row_number() over (partition by o.customer_id order by o.order_date)` | reported, `missing` |
| U16 | `fct_order_events` | `sum(amount) over (partition by order_id order by event_at)` over a `UNION ALL` model | reported, `missing` (worst branch) |
| U17 | `dim_customers` | `row_number() over (partition by customer_key ...)`, key computed upstream | reported, `missing` |
| S15 | `fct_orders` | `sum(...) over (partition by coalesce(c.country_code, 'XX'))` | must not report |

Unit tests in `tests/test_rules.py`: two partition columns give one finding with two columns;
a `COALESCE`d partition and a window with only `ORDER BY` give nothing; partition columns read
through a pass-through CTE resolve to the table, while a `UNION` of two tables or a computed
CTE column resolve to the model itself.

## How it is detected

```mermaid
flowchart TD
    A["compiled SQL (manifest.json)"] --> B["parse and qualify (sqlglot)"]
    B --> C["rule 58: every exp.Window with partition_by"]
    C --> D{"partition column unguarded?"}
    D -- no --> X["no finding"]
    D -- yes --> E["finding column, role partition"]
    E --> F["lineage: walk column upstream to origin"]
    F --> G["coverage: not_null test on the path?"]
    G --> H{"exception matches?"}
    H -- yes --> I["status exception / exception_expired"]
    H -- no --> J["status covered / weakly_covered / partially_covered / missing"]
```

1. **Compiled SQL to tree.** Each model's `compiled_code` is parsed and qualified, so every
   column carries its table alias.
2. **Rule.** `PartitionNullable.detect` finds the windows and unguarded partition columns.
3. **Finding columns.** `ctx.finding_columns(columns, "partition")` records each column with
   the relation it is read from (following pass-through CTEs; the model itself when computed
   or read from several relations).
4. **Lineage.** The column is walked upstream until a stop: `source`, `computed`,
   `outer_join`, `guarded_by_filter` (`WHERE col IS NOT NULL`, also in the finding model's own
   SELECT), `not_analyzable` or `unresolved`. A `UNION` gives one origin per branch.
5. **Coverage.** On each path, from the relation the column is read from up to the origin, the
   first `not_null_tests` test (`not_null`, `dbt_expectations.expect_column_values_to_not_be_null`
   by default) or `not_null` / `primary_key` constraint covers it. A `guarded_by_filter` stop
   counts as covered. Tests on the finding model or downstream of it do not count (U15: the
   `not_null` on `fct_orders.customer_id` is not on the path). Weak tests (`severity: warn`,
   `where`, disabled, unenforced constraint) give `weakly_covered`.
6. **Status.** Several partition columns, only some covered, give `partially_covered`. Not
   `covered` findings are then matched against exceptions.

## Report output

Real row from the fixture scan (`uv run tripwire scan --no-profile --fail-on none ...`):

```text
CASE  MODEL             COLUMN    ROLE       READ FROM           ORIGIN                                                            STATUS   TEST                                                                     FINGERPRINT  SNIPPET
58    fct_order_events  order_id  partition  int_payment_events  guarded_by_filter stg_payments.order_id, source refunds.order_id  missing  missing [covered: IS NOT NULL filter on stg_payments.order_id; missing]  3402e328     PARTITION BY int_payment_events.order_id
```

The CSV report has one row per origin (here two: the covered `stg_payments` branch and the
`missing` refunds branch), with `path`, `origin_kind`, `coverage_status` and the test columns.

## How to fix / cover it

- **Filter NULLs** when NULL-key rows should not be ranked: `where customer_id is not null`
  before the window. In the same SELECT or upstream this also stops the lineage walk as
  `guarded_by_filter`, which counts as covered.
- **Coalesce to a sentinel** (`partition by coalesce(customer_id, -1)`) only if treating all
  NULLs as one group is really intended; the rule then stops reporting. If each NULL row must
  stay separate, partition by a unique fallback instead, e.g. `coalesce(customer_id, order_id)`
  when the types match.
- **Add a `not_null` test** on the column at the origin reported by the scan (or let
  `tripwire suggest` write it). If `dbt test` then fails, the data has NULLs and the SQL needs
  a fix rather than a test.
- **Accept it** with a reason in `tripwire_exceptions.yml`:

```yaml
exceptions:
  - case: 58
    model: fct_orders
    column: customer_id
    fingerprint: 66733a32
    reason: "guest orders without customer are intentionally sequenced together"
    expires: 2027-06-30
```

## Limitations

- Nullability is not read from the catalog: a column that can never be NULL but has no test is
  still `missing` until a test, filter or exception says otherwise.
- Partition expressions under functions outside the NULL-preserving list (for example
  `date_trunc('month', col)`) are not inspected, even when they return NULL for NULL input.
- The rule uses the built-in NULL-preserving list; extra `null_preserving_functions` in
  `tripwire.yml` affect the lineage walk, not which partition columns the rule collects.
- Any guard function counts, whatever it substitutes, so a `COALESCE` to a sentinel that
  still merges unrelated rows is accepted.
- Singular tests and tests downstream of the finding model are not counted as coverage.
- Python models and models that do not parse are not analyzed.

## References

- Rule: [`c58_partition_nullable.py`](../../src/tripwire/rules/c58_partition_nullable.py)
- Helpers: [`helpers.py`](../../src/tripwire/rules/helpers.py),
  [`base.py`](../../src/tripwire/rules/base.py),
  [`sqlutil.py`](../../src/tripwire/sqlutil.py)
- Lineage and coverage: [`lineage.py`](../../src/tripwire/lineage.py),
  [`coverage.py`](../../src/tripwire/coverage.py), [`config.py`](../../src/tripwire/config.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py)
- Fixture: [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml),
  [`fct_orders.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders.sql),
  [`fct_order_events.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_events.sql),
  [`dim_customers.sql`](../../fixtures/dbt_fixture/models/marts/dim_customers.sql),
  [`int_payment_events.sql`](../../fixtures/dbt_fixture/models/intermediate/int_payment_events.sql),
  [`int_customers_keyed.sql`](../../fixtures/dbt_fixture/models/intermediate/int_customers_keyed.sql)
- Original list: [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md) (Polish)
- All cases: [`../index.md`](../index.md)
