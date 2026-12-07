# Case 2: Duplicate keys on the "one" side of a join

A join that is meant to be N:1 or 1:1 (facts to a lookup table) silently becomes 1:N when the
lookup side has repeated keys: every matching fact row is copied once per duplicate, and every
`COUNT` and `SUM` over the facts grows. Tripwire finds, for each join in the compiled SQL, the
side that is "one" (measured on the data, or proven by tests or SQL shape when there is no data),
traces that side's key columns upstream and checks whether a uniqueness test protects them.

## Definition

Case **2** in the silent killers list (`lista-cichych-zabojcow.md`, section "JOIN i relacje
między tabelami"):

| # | Pattern | What goes wrong silently |
| --- | --- | --- |
| 2 | Duplicate keys on the "one" side of a join (the relation was meant to be 1:1 or N:1) | Fan-out: every row of A is multiplied by the number of matches in B; `COUNT` and `SUM` of A's metrics grow |

The join key on the "dictionary" side is assumed unique. Nothing in SQL enforces that: a join
with duplicate keys is valid SQL, it runs without error and returns more rows than the input.
Downstream aggregates are inflated, and nothing in the output looks broken. (Duplicates on
*both* sides are case 3, which tripwire does not cover.)

## Example

```text
orders                         customers
order_id | customer_id | amount   customer_id | country
---------+-------------+-------   ------------+--------
1        | 10          | 100      10          | PL
2        | 10          | 50       10          | PL      <- duplicate key
3        | 20          | 30       20          | DE
```

```sql
select o.order_id, c.country, o.amount
from orders as o
inner join customers as c on o.customer_id = c.customer_id
```

| | Rows | `SUM(amount)` |
| --- | --- | --- |
| Expected (customers unique on `customer_id`) | 3 | 180 |
| Actual (customer 10 twice) | 5 | 330 |

Orders 1 and 2 each match two customer rows, so they appear twice. No error, no NULLs, just
bigger numbers.

## What tripwire detects

- **Only the "one" side's key is reported.** For `o.order_id = p.order_id` from orders (unique)
  to payments (many), the finding has one column, `order_id` read from `stg_orders`, role
  `one_side_key`. When both sides are "one" (1:1), both keys are in the finding (column group
  `left` / `right`).
- **Many-to-many joins are not reported.** When neither side is "one", the join is counted as
  `many_to_many` in the scan summary (`Joins: 5 with a one side (0 not profiled), 1 many_to_many`).
  Joins without an equality between columns of two relations (e.g. `CROSS JOIN`) are skipped.
- **Threshold.** A side is "one" when
  `dup_ratio = duplicates / (duplicates + uniques) <= almost_unique_max_dup_ratio` (default
  `0.01`, i.e. 1%; exactly 1% counts as "one"). `duplicates` are distinct non-NULL keys that
  occur more than once, `uniques` those that occur once. NULL keys are excluded: they are case 1.
- **Evidence order** (per side, in [`cardinality.py`](../../src/tripwire/cardinality.py)):
  1. `profile`: the data decides. A uniqueness test contradicted by the data does not make the
     side "one"; it is kept and the note says `... contradicted by data`.
  2. `fallback_tested`, only when the profile has no answer (profile off, relation empty or not
     built, all keys NULL, query failed): a test from `uniqueness_tests` (`unique`,
     `dbt_utils.unique_combination_of_columns`, …) or a `primary_key` / `unique` constraint, on a
     subset of the join key. A test with a `where` config does not count; `severity: warn` does.
  3. `fallback_sql_shape`: the input's SQL makes the key unique: a final `GROUP BY` on it,
     `SELECT DISTINCT` / `DISTINCT ON`, `QUALIFY ROW_NUMBER() OVER (PARTITION BY key …) = 1`,
     `WHERE rn = 1` over such a row number computed in the input, or a distinct `UNION`. A CTE or
     model that only projects and filters one input passes the check on to that input (renames
     followed); snapshots are not passed through.
- **Only bare key columns count.** `UPPER(c.id) = o.id` cannot make a side "one", since a
  function can merge two keys.
- **"not profiled".** A finding whose "one" side was decided by a fallback has `profiled: false`
  and its note ends with `, not profiled`; the summary counts them (`K not profiled`).
- **Lineage stops at a grain change.** The key is traced in `grain` mode
  ([`lineage.py`](../../src/tripwire/lineage.py)): only bare columns and renames continue, and the
  walk stops (`grain_change`) at the first SELECT with a join, `UNION`, `GROUP BY`, `DISTINCT`,
  `QUALIFY` or `UNNEST` / `FLATTEN`. NULL filters and outer joins do not matter here.

**Fixture** ([`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml)):

| Id | Model | Join | One side | `dup_ratio` (left / right) | Coverage |
| --- | --- | --- | --- | --- | --- |
| U04 | `fct_orders` | `o.customer_id = c.customer_id` | right (the `customers` CTE over `stg_customers`) | 0.5 / 0.0 | covered (`unique` on `stg_customers`) |
| U05 | `fct_order_payments` | `o.order_id = p.order_id` | left (`stg_orders`, 1:N) | 0.0 / 0.25 | covered |
| U06 | `fct_orders_without_refunds` | `o.order_id = r.order_id` | left (`stg_orders`) | 0.0 / 0.5 | covered |
| U20 | `fct_shipment_events` | `e.shipment_id = s.shipment_id` | right: 1 of 200 keys repeats (0.5% <= 1%) | 0.5 / 0.005 | missing |
| U21 | `fct_shipment_labels` | `s.tracking_number = l.tracking_number` | right; `shipments` has a warn `unique` test, but 3 of 198 keys repeat (1.52%) | 0.01515 / 0.0 | weakly_covered (`unique` with `where`) |

`must_not_report` S03: `fct_payment_refund_pairs`, `p.order_id is not distinct from r.order_id`
(payments to refunds, N:M), counted as `many_to_many`.

## How it is detected

1. `JoinFanout.detect` ([`c02_fanout.py`](../../src/tripwire/rules/c02_fanout.py)) collects every
   `JOIN` of the model with its sqlglot scope.
2. `Cardinality.prefetch` finds each join's key columns (equalities in `ON`, also `IS NOT
   DISTINCT FROM`) and the relation each bare key is read from, and builds one profile target per
   side: the physical relation for a `ref()` / `source()`, or the CTE / subquery rebuilt from the
   model's own `WITH` clause (so the same rows are measured that the join sees). Recursive CTEs
   are not profiled.
3. `Profiler.prefetch` puts all uncached targets of the model into **one query**, one grouped CTE
   per side and one `UNION ALL` branch per side (`_tw_id` = side index). Targets that need CTEs
   from a nested `WITH` run alone. If the batch fails, each target is retried alone, so one bad
   input does not cost the others their profile.
4. Results are cached per target for the whole scan; the cache key is the standalone query SQL,
   so the same relation or CTE in another model is not queried again (fixture: 5 queries).
5. `Cardinality.one_side` decides each side (profile, then fallback) and the join's side:
   `left`, `right`, `both` or `none`.
6. For `none`, `many_to_many` is incremented. Otherwise the "one" key columns are traced in
   `grain` mode and the finding gets `one_side`, `evidence`, `left_dup_ratio`, `right_dup_ratio`,
   `profiled` and the note.
7. Coverage ([`coverage.py`](../../src/tripwire/coverage.py)) looks for a uniqueness test on a
   subset of the key at a node every key column passes, from the relation the key is read from
   up to its origin; the first sufficient test wins, weak ones (`severity: warn`, `where`,
   disabled) give `weakly_covered`.

The profile query ([`profile.py`](../../src/tripwire/profile.py)), built with sqlglot for the
target dialect (`count_if` and `=`, valid in DuckDB and Snowflake):

```sql
with _tw_g0 as (
    select k1, k2, count(*) as _tw_cnt
    from <input relation or CTE>
    where k1 is not null and k2 is not null
    group by k1, k2
)
select 0 as _tw_id, count_if(_tw_cnt > 1) as duplicates, count_if(_tw_cnt = 1) as uniques
from _tw_g0
-- union all select 1 as _tw_id, ... from _tw_g1   (one branch per join side of the model)
```

The backend follows the active dbt target in `profiles.yml`: `DuckDBBackend` opens the DuckDB
file read-only; any other adapter (Snowflake) uses `DbtShowBackend`, `dbt show --inline` through
the project's own dbt connection, with a temporary `--target-path` so `target/manifest.json` is
not rewritten. `--profile-db path.duckdb` picks a DuckDB file directly; `--no-profile` (or case 2
not in `enabled_cases`) turns the profile off. If it cannot connect, `scan` prints
`Profile: unavailable (…)` and uses the fallback only.

```mermaid
flowchart TD
    A["Join side: relation + bare key columns"] --> B{"Profile available?"}
    B -- no --> F1
    B -- yes --> C["Run or reuse profile query"]
    C --> D{"duplicates + uniques > 0?"}
    D -- "no (empty, all NULL, query failed)" --> F1
    D -- yes --> E{"dup_ratio <= 1%?"}
    E -- yes --> ONE_P["one: evidence profile"]
    E -- no --> MANY["many (a contradicted unique test is noted)"]
    F1{"Uniqueness test or constraint on a subset of the key?"}
    F1 -- yes --> ONE_T["one: fallback_tested, not profiled"]
    F1 -- no --> F2{"SQL shape: GROUP BY, DISTINCT, QUALIFY ROW_NUMBER() = 1, rn = 1, pass-through"}
    F2 -- yes --> ONE_S["one: fallback_sql_shape, not profiled"]
    F2 -- no --> MANY2["many"]
    ONE_P --> J{"Join result"}
    ONE_T --> J
    ONE_S --> J
    MANY --> J
    MANY2 --> J
    J -- "left / right / both" --> R["Finding: trace one-side key, check unique coverage"]
    J -- none --> N["Not reported, many_to_many += 1"]
```

```mermaid
sequenceDiagram
    participant S as tripwire scan
    participant R as JoinFanout
    participant C as Cardinality
    participant P as Profiler
    participant B as DuckDB (read-only) or dbt show
    S->>R: detect(model)
    R->>C: prefetch(joins of the model)
    C->>P: prefetch(targets, root CTEs)
    P->>B: one UNION ALL query for uncached targets
    B-->>P: rows (_tw_id, duplicates, uniques)
    P->>P: cache counts per target
    loop each join
        R->>C: one_side(join)
        C->>P: counts(target)
        P-->>C: cached counts or None
        C->>C: dup_ratio check, else tests/constraints, else SQL shape
        C-->>R: side, evidence, dup_ratio per side
    end
    R-->>S: findings (one_side_key columns) and many_to_many count
```

## Report output

From the fixture scan (`uv run tripwire scan --fail-on none --manifest fixtures/dbt_fixture/target/manifest.json --catalog fixtures/dbt_fixture/target/catalog.json --project-dir fixtures/dbt_fixture`),
CSV report:

```text
finding_id,case,model,snippet,column,role,path,origin_node,origin_column,origin_kind,coverage_status,status,test_name,test_node,test_column,fingerprint,note
F009,2,fct_shipment_events,e.shipment_id = s.shipment_id,shipment_id,one_side_key,fct_shipment_events>shipments,source.tripwire_fixture.shop.shipments,shipment_id,source,missing,missing,,,,b8d557ba,left many: dup_ratio 50.00%; right profile: dup_ratio 0.50% on shipments(shipment_id)
```

Other notes from the same run:

- `left many: dup_ratio 1.52%, fallback_tested: unique on shipments(tracking_number) contradicted by data; right profile: dup_ratio 0.00% on shipment_labels(tracking_number)`
- `left many: dup_ratio 50.00%; right profile: dup_ratio 0.00% on fct_orders.customers(customer_id)` (a CTE input)
- with `--no-profile`: `left fallback_tested: unique on stg_orders(order_id), not profiled`

The JSON report adds a `case_2` block per finding:
`{"one_side": "right", "evidence": "profile", "left_dup_ratio": 0.5, "right_dup_ratio": 0.005, "profiled": true}`.
For a 1:1 join `evidence` names both sides, e.g. `left:profile right:fallback_tested`.

## How to fix / cover it

**Cover the key with a test at its origin.** `tripwire suggest` prints one test per missing path:
`unique` for a single-column key, `dbt_utils.unique_combination_of_columns` for a composite key
(at the first origin node all key columns pass). For U20:

```yaml
# models/staging/_sources.yml
sources:
  - name: shop
    tables:
      - name: shipments
        columns:
          - name: shipment_id
            data_tests:
              # fixes F009 case 2 fct_shipment_events b8d557ba
              - unique
```

A test with `severity: warn` or a `where` config only gives `weakly_covered`. Then run `dbt test`:
a failing test means the data really has duplicates.

**Fix the SQL** when the duplicates are real: deduplicate the "one" side before the join.

```sql
with customers as (
    select *
    from {{ ref('stg_customers') }}
    qualify row_number() over (partition by customer_id order by updated_at desc) = 1
)
select o.order_id, c.country, o.amount
from {{ ref('stg_orders') }} as o
inner join customers as c on o.customer_id = c.customer_id
```

(or `GROUP BY customer_id` / `SELECT DISTINCT` on the key columns, or aggregate the "many" side
to the join grain first).

**Accept it** in `tripwire_exceptions.yml` when the duplicates are understood:

```yaml
exceptions:
  - case: 2
    model: fct_shipment_events
    column: shipment_id
    fingerprint: b8d557ba
    reason: "one duplicated shipment_id is a known carrier resend, deduplicated in the BI layer"
    expires: 2027-03-31
```

When a key's origin is inside the finding model itself (no upstream node to test), `suggest`
prints an exception entry with an empty `reason` to fill in instead.

## Limitations

- **The profile needs data.** On an empty or not built relation (e.g. `dbt run --empty`) the
  profile has no answer and the fallback decides; such findings are "not profiled", and a join
  whose sides have no test and no unique SQL shape is counted as `many_to_many` instead
  (`fct_shipment_events` is not reported with `--no-profile`).
- **The fallback can be wrong.** A `severity: warn` unique test counts as evidence, so without
  data `shipments(tracking_number)` is taken as "one" although 1.52% of its keys repeat.
- **The profile measures the rows present at scan time** on the target tripwire connects to (dev
  DuckDB data may differ from production); a side under 1% today is not proof for tomorrow.
- **Cost on Snowflake.** The profile runs real queries through `dbt show`: one batched query per
  model with joins (fewer with the cache), which uses warehouse credits; the Snowflake CI template
  passes `--no-profile`. dbt-core and the adapter must be installed where tripwire runs.
- **Left side after earlier joins**: the left key is checked on its own relation only.
- Recursive CTEs and inputs other than tables, CTEs and subqueries are not profiled. Expression
  keys (`UPPER(id)`) are never "one".
- Duplicates on both sides (case 3, many-to-many) are out of scope: not reported.

## References

- Rule: [`src/tripwire/rules/c02_fanout.py`](../../src/tripwire/rules/c02_fanout.py)
- One-side decision: [`src/tripwire/cardinality.py`](../../src/tripwire/cardinality.py)
- Profile query and backends: [`src/tripwire/profile.py`](../../src/tripwire/profile.py)
- Lineage (`grain` mode): [`src/tripwire/lineage.py`](../../src/tripwire/lineage.py)
- Coverage and suggestions: [`src/tripwire/coverage.py`](../../src/tripwire/coverage.py),
  [`src/tripwire/suggest.py`](../../src/tripwire/suggest.py),
  [`src/tripwire/tests_index.py`](../../src/tripwire/tests_index.py),
  [`src/tripwire/config.py`](../../src/tripwire/config.py)
- Helpers: [`src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py),
  [`src/tripwire/rules/base.py`](../../src/tripwire/rules/base.py)
- Tests: [`tests/test_cardinality.py`](../../tests/test_cardinality.py),
  [`tests/test_rules.py`](../../tests/test_rules.py)
- Fixture: [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml),
  [`fct_orders.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders.sql),
  [`fct_order_payments.sql`](../../fixtures/dbt_fixture/models/marts/fct_order_payments.sql),
  [`fct_orders_without_refunds.sql`](../../fixtures/dbt_fixture/models/marts/fct_orders_without_refunds.sql),
  [`fct_shipment_events.sql`](../../fixtures/dbt_fixture/models/marts/fct_shipment_events.sql),
  [`fct_shipment_labels.sql`](../../fixtures/dbt_fixture/models/marts/fct_shipment_labels.sql),
  [`fct_payment_refund_pairs.sql`](../../fixtures/dbt_fixture/models/marts/fct_payment_refund_pairs.sql),
  [`_sources.yml`](../../fixtures/dbt_fixture/models/staging/_sources.yml)
- Plan and pattern list: [`tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md),
  [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md), [`README.md`](../../README.md)
- All cases: [`../index.md`](../index.md)
