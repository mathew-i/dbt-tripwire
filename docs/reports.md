# Reports and exit codes

After the findings table, `scan` prints a summary of findings per case and status, the runtime
and the result. `--out` writes the report to a file; repeat it to write several. The format
comes from the extension (`.json` gives JSON, anything else CSV), or from `--format csv|json`.

```sh
tripwire scan --out reports/tripwire.csv --out reports/tripwire.json
```

## CSV

One row per finding column per origin. A column read from a `UNION` has one row per branch.

| Column | What |
| --- | --- |
| `finding_id` | `F001`, … in report order (case, model, snippet). Changes when findings are added; use `fingerprint` to track one |
| `case`, `model`, `snippet` | Case number, model name, the matched SQL (whitespace collapsed) |
| `column`, `role` | The column as read in the model, and its part in the pattern |
| `path` | Node names the walk passed, `>`-separated, finding model first |
| `origin_node`, `origin_column`, `origin_kind` | Where the walk stopped: unique_id, column name there, origin kind |
| `coverage_status` | This path's coverage: `covered`, `weakly_covered`, `missing` |
| `status` | The finding's status, the one `--fail-on` looks at |
| `test_name`, `test_node`, `test_column` | The sufficient test on this path, else the nearest weak one |
| `fingerprint` | Stable id: model, case, columns, normalized SQL |
| `note` | Rule note (e.g. case 2 `dup_ratio`, case 44 dialect difference) and the exception reason |

Two rows of the fixture's report (`tests/golden/fixture_report.csv`): one finding, two key columns, one tested and one not:

```csv
finding_id,case,model,snippet,column,role,path,origin_node,origin_column,origin_kind,coverage_status,status,test_name,test_node,test_column,fingerprint,note
F002,1,fct_orders,o.customer_id = c.customer_id,customer_id,key_left,fct_orders>int_orders_enriched>stg_orders>orders,source.tripwire_fixture.shop.orders,customer_id,source,missing,partially_covered,,,,2746701a,
F002,1,fct_orders,o.customer_id = c.customer_id,customer_id,key_right,fct_orders>stg_customers>customers,source.tripwire_fixture.shop.customers,customer_id,source,covered,partially_covered,dbt_expectations.expect_column_values_to_not_be_null,model.tripwire_fixture.stg_customers,customer_id,2746701a,
```

## JSON

The JSON report has the same data nested, with the scan metadata around it:

```mermaid
flowchart LR
    R["report"] --> META["tripwire_version, dialect, semantics,<br/>dbt_version, fail_on, runtime_seconds,<br/>counts, selection"]
    R --> SUM["summary<br/>by status, by case"]
    R --> FS["findings[]"]
    R --> ORPH["orphaned_exceptions[]"]
    FS --> F["finding<br/>id, case, model, snippet, status,<br/>fingerprint, note, exception"]
    F --> COLS["columns[]<br/>column, role, relation, coverage"]
    COLS --> ORIG["origins[]<br/>node, column, kind, path,<br/>coverage: status, test, weak tests"]
```

- `counts` holds the scan counters: parsed, selected, not analyzable, joins, profile queries,
  lineage walks, generic tests, exceptions.
- `selection` holds the selector options and the selected and total model counts. It is
  `null` for a full scan.
- `semantics` is `duckdb` or `snowflake`: the NULL rules case 44 applied.

`ci/job_summary.py` turns the JSON report into a GitHub job summary (counts per status, runtime).

## Exit codes

| Exit code | When |
| --- | --- |
| 0 | No finding has a `--fail-on` status (also: `Nothing to scan` for an empty selection) |
| 1 | At least one does. Default `--fail-on`: `missing`, `partially_covered`, `exception_expired` |
| 2 | Tool error: missing, unsupported or stale artifacts; invalid `tripwire.yml` or exceptions file; bad option; `dbt ls` failure |

`--fail-on none` never fails on findings. Adding `exception_orphaned` also fails on stale
exception entries. The last line of `scan` is always
`Result: PASS|FAIL (--fail-on …[; selection])`.
