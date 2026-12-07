# Case 44: CONCAT / || with a nullable argument

Building a string from several columns (`first_name || ' ' || last_name`,
`CONCAT(first_name, ' ', last_name)`) quietly returns NULL for every row where one of the
arguments is NULL. The query runs, the column exists, and a share of the rows has no value
(no name, no key, no label). How much depends on the engine: `||` returns NULL on DuckDB and
Snowflake, but `CONCAT` returns NULL only on Snowflake, so a model tested on DuckDB can look
correct and break on Snowflake. Tripwire reports each such expression with an argument column
that is not NULL-guarded, traces those columns upstream and checks for a `not_null` test.

## Definition

| | |
| --- | --- |
| Number in the silent killers list | 44 |
| Pattern | `CONCAT` / `\|\|` with a nullable argument |
| Effect | The whole result is NULL when any argument is NULL |

Why it is silently wrong: string concatenation does not fail on NULL. A single NULL argument
turns the whole result into NULL, so the row is still there, but the built value is gone. A
`full_name`, a surrogate key built from parts, or a label that is NULL then disappears in
joins, `GROUP BY` and `COUNT(col)` further down.

Engine behaviour:

| Expression | DuckDB | Snowflake |
| --- | --- | --- |
| `a \|\| b` with `b` NULL | NULL | NULL |
| `CONCAT(a, b)` with `b` NULL | `a` (NULL arguments are skipped) | NULL |
| `CONCAT_WS(sep, a, b)` with `b` NULL | `a` (NULL arguments are skipped) | NULL |

## Example

```sql
-- customers
-- customer_id | first_name | last_name
-- 1           | 'Ada'      | 'Lovelace'
-- 2           | 'Plato'    | NULL

select
    customer_id,
    first_name || ' ' || last_name     as full_name,
    concat(first_name, ' ', last_name) as full_name_concat
from customers
```

| customer_id | `full_name` (DuckDB) | `full_name` (Snowflake) | `full_name_concat` (DuckDB) | `full_name_concat` (Snowflake) |
| --- | --- | --- | --- | --- |
| 1 | `Ada Lovelace` | `Ada Lovelace` | `Ada Lovelace` | `Ada Lovelace` |
| 2 | NULL | NULL | `Plato ` | NULL |

## What tripwire detects

Rule [`c44_concat_nullable.py`](../../src/tripwire/rules/c44_concat_nullable.py), class
`ConcatNullable`, looks at three node kinds in each model's compiled SQL:

- **`||` chains** (`exp.DPipe`). A chain `a || ' ' || b` is nested `||` nodes; only the
  outermost one is reported (parentheses are looked through), with the columns of all
  operands. So one chain gives one finding, not one per `||`. Reported under both semantics,
  without a note.
- **`CONCAT(...)` and `CONCAT_WS(...)`** (`exp.Concat`, `exp.ConcatWs`). Reported only under
  `semantics: snowflake`, with the note `DuckDB/Snowflake difference`. Under
  `semantics: duckdb` they are skipped, since DuckDB skips NULL arguments there.

For each argument, the columns whose NULL makes it NULL are collected: through parentheses,
plain `CAST`, the NULL-preserving functions (`upper`, `lower`, `trim`, `ltrim`, `rtrim`,
`round`, `abs`, `substr`), arithmetic and nested `||`. Literals add nothing, so `'a' || 'b'`
is not reported. A column is dropped when it is NULL-guarded inside its argument (a guard
around the whole `||` / `CONCAT` does not count):

- `COALESCE(col, '')`, `IFNULL`, `NVL`, `NVL2`, `ZEROIFNULL`,
- `IFF(col IS NULL, '', col)` or `CASE WHEN col IS NULL THEN … ELSE col END`,
- a sibling `OR col IS NULL` in the same clause.

The expression is reported when at least one argument column is left; each such column becomes
a finding column with role `arg`. The same expression repeated in several CTEs of one model is
reported once (findings are deduplicated on model, case, normalized expression and columns).

Fixture ([`dim_customers.sql`](../../fixtures/dbt_fixture/models/marts/dim_customers.sql)):

| Id in `expected_findings.yml` | Snippet | Semantics | Note |
| --- | --- | --- | --- |
| U13 | `first_name \|\| ' ' \|\| last_name as full_name` | both | |
| U14 | `concat(first_name, ' ', last_name) as full_name_concat` | `snowflake` only (`semantics: [snowflake]`) | `DuckDB/Snowflake difference` |

Both report `first_name` and `last_name` (role `arg`, read from `int_customers_keyed`, origin
`source.tripwire_fixture.shop.customers`), coverage `missing`.

`must_not_report`:

| Id | Model | Snippet | Why |
| --- | --- | --- | --- |
| S13 | `dim_customers` | `coalesce(first_name, '') \|\| ' ' \|\| coalesce(last_name, '')` | Every nullable argument wrapped in COALESCE |
| S14 | `int_customers_keyed` | `coalesce(national_id, '') \|\| '\|' \|\| coalesce(cast(valid_from as varchar), '')` | Every nullable argument wrapped in COALESCE |

## How it is detected

1. `dbt compile` / `dbt docs generate` give `manifest.json` and `catalog.json`; tripwire parses
   each model's compiled SQL with sqlglot in the project dialect and qualifies the columns.
2. The scan decides the semantics: `--semantics`, else `semantics` in `tripwire.yml`, else
   `snowflake` (logged as `Semantics: … (source)` and written to the JSON report).
3. Rule 44 walks the tree as described above and emits findings.
4. Each finding column is traced upstream (lineage) to its origin.
5. Coverage: along the path, a `not_null` test (or
   `dbt_expectations.expect_column_values_to_not_be_null`, a `not_null` / `primary_key`
   constraint) covers the column; tests on the finding model itself do not count.
6. Exceptions from `tripwire_exceptions.yml` are applied, then the report is written.

```mermaid
flowchart TD
    A["compiled SQL of a model"] --> B["parse and qualify (sqlglot)"]
    B --> C{"node kind"}
    C -->|"a #124;#124; b"| D{"outermost || ?"}
    D -->|no| X["skip"]
    D -->|yes| E["operands of the whole chain"]
    C -->|"CONCAT / CONCAT_WS"| S{"semantics"}
    S -->|duckdb| X
    S -->|snowflake| F["arguments, note: DuckDB/Snowflake difference"]
    E --> G["columns that propagate NULL"]
    F --> G
    G --> H{"column NULL-guarded?"}
    H -->|"yes (COALESCE, IFF ...)"| X
    H -->|no| I["finding column, role arg"]
    I --> J["lineage to origin"]
    J --> K["coverage: not_null on the path?"]
    K --> L["exceptions, report"]
```

Semantics per project kind, as chosen by `tripwire init`
([`init.py`](../../src/tripwire/init.py)); `--semantics` on `init` overrides it:

| Project kind | Detected when | `semantics` written | Case 44 reports |
| --- | --- | --- | --- |
| duckdb | manifest adapter `duckdb`, no Snowflake target in the profile | `duckdb` | `\|\|` only |
| snowflake | manifest adapter `snowflake`, no DuckDB target | `snowflake` | `\|\|`, `CONCAT`, `CONCAT_WS` |
| dual | the profile has DuckDB and Snowflake targets | `snowflake` | `\|\|`, `CONCAT`, `CONCAT_WS` |
| other | any other adapter | `snowflake` | `\|\|`, `CONCAT`, `CONCAT_WS` |

A dual project (DuckDB in dev, Snowflake in production) uses `snowflake`, so a `CONCAT` that is
fine in dev but NULL in production is still reported.

## Report output

Fixture, `tripwire scan --no-profile --fail-on none --semantics snowflake` (CSV, case 44 rows):

```text
finding_id,case,model,snippet,column,role,path,origin_node,origin_column,origin_kind,coverage_status,status,test_name,test_node,test_column,fingerprint,note
F016,44,dim_customers,"CONCAT(int_customers_keyed.first_name, ' ', int_customers_keyed.last_name)",first_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,first_name,source,missing,missing,,,,7152a57e,DuckDB/Snowflake difference
F016,44,dim_customers,"CONCAT(int_customers_keyed.first_name, ' ', int_customers_keyed.last_name)",last_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,last_name,source,missing,missing,,,,7152a57e,DuckDB/Snowflake difference
F017,44,dim_customers,int_customers_keyed.first_name || ' ' || int_customers_keyed.last_name,first_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,first_name,source,missing,missing,,,,de54dd0d,
F017,44,dim_customers,int_customers_keyed.first_name || ' ' || int_customers_keyed.last_name,last_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,last_name,source,missing,missing,,,,de54dd0d,
```

The same with `--semantics duckdb`: the `CONCAT` finding is gone, the `||` one stays (finding
ids are numbered per scan, so it becomes `F016`; the fingerprint `de54dd0d` is unchanged):

```text
F016,44,dim_customers,int_customers_keyed.first_name || ' ' || int_customers_keyed.last_name,first_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,first_name,source,missing,missing,,,,de54dd0d,
F016,44,dim_customers,int_customers_keyed.first_name || ' ' || int_customers_keyed.last_name,last_name,arg,dim_customers>int_customers_keyed>stg_customers>customers,source.tripwire_fixture.shop.customers,last_name,source,missing,missing,,,,de54dd0d,
```

In the console summary case 44 has 2 missing findings under `snowflake` and 1 under `duckdb`.

## How to fix / cover it

Make NULL explicit in the SQL, which also silences the rule:

```sql
coalesce(first_name, '') || ' ' || coalesce(last_name, '')                as full_name,
concat(coalesce(first_name, ''), ' ', iff(last_name is null, '', last_name)) as full_name_concat
```

If you want DuckDB's "skip NULL" behaviour on Snowflake too, wrap each argument in `COALESCE`
(or `NVL`); `CONCAT_WS` does not skip NULL on Snowflake either.

Or prove the columns cannot be NULL with a test on the path (at the origin or an upstream
model), e.g. in the sources file:

```yaml
columns:
  - name: first_name
    data_tests: [not_null]
  - name: last_name
    data_tests: [not_null]
```

`tripwire suggest` prints these `not_null` tests for each failing finding.

If NULL is acceptable (the value is only for display), record an exception:

```yaml
exceptions:
  - case: 44
    model: dim_customers
    fingerprint: 7152a57e      # the CONCAT expression only
    reason: "full_name_concat is display-only; NULL is acceptable"
    owner: data-team
    expires: 2027-06-30
```

## Limitations

- Only `||`, `CONCAT` and `CONCAT_WS` are matched; other string builders (`FORMAT`, `LISTAGG`,
  `ARRAY_TO_STRING`, Jinja macros that expand to something else) are not.
- Argument columns behind any function outside the NULL-preserving list (for example
  `replace(col, …)`) are not collected, so such an argument is not reported.
- Guards are recognized syntactically inside the expression. A `WHERE col IS NOT NULL` in the
  same query does not stop the finding (though it can cover the column during coverage).
- The column types are not checked: a column that is NULL-free in practice but has no test is
  reported.
- Semantics is one setting per scan, not per model or target. `semantics: duckdb` on a project
  that also runs on Snowflake hides real `CONCAT` problems.
- The engine difference itself is documented, not yet confirmed by a fixture run on Snowflake
  (open item in Phase 9 of the implementation plan).

## References

- Rule: [`src/tripwire/rules/c44_concat_nullable.py`](../../src/tripwire/rules/c44_concat_nullable.py)
- Guards and NULL-propagating columns: [`src/tripwire/rules/helpers.py`](../../src/tripwire/rules/helpers.py),
  [`src/tripwire/rules/base.py`](../../src/tripwire/rules/base.py)
- Semantics: [`src/tripwire/config.py`](../../src/tripwire/config.py),
  [`src/tripwire/cli.py`](../../src/tripwire/cli.py) (`--semantics`),
  [`src/tripwire/init.py`](../../src/tripwire/init.py)
- Tests: [`tests/test_rules.py`](../../tests/test_rules.py) (`test_c44_*`),
  [`tests/test_init.py`](../../tests/test_init.py) (`test_semantics_decides_concat`)
- Fixture: [`dim_customers.sql`](../../fixtures/dbt_fixture/models/marts/dim_customers.sql),
  [`int_customers_keyed.sql`](../../fixtures/dbt_fixture/models/intermediate/int_customers_keyed.sql),
  [`expected_findings.yml`](../../fixtures/dbt_fixture/expected_findings.yml) (U13, U14, S13, S14)
- Plan and original list: [`tripwire-implementation-plan.md`](../../tripwire-implementation-plan.md),
  [`lista-cichych-zabojcow.md`](../../lista-cichych-zabojcow.md) (case 44)
- All cases: [`../index.md`](../index.md)
