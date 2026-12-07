# Configuration

Tripwire reads `tripwire.yml` from the working directory, else from the project directory, if
present. `--config` points to another file. Every key is optional. `tripwire init` writes a
starting file with the detected `dialect` and `semantics`. Unknown keys and invalid values
stop the scan with exit code 2.

```yaml
dialect: duckdb                      # default: the manifest's adapter type; --dialect wins
semantics: duckdb                    # case 44 NULL rules: duckdb or snowflake (default); --semantics wins
enabled_cases: [1, 2, 5, 13, 17, 21, 22, 44, 58]
fail_on: [missing, partially_covered, exception_expired]   # --fail-on wins
almost_unique_max_dup_ratio: 0.01    # data profile: max duplicated keys / distinct keys for "one"
uniqueness_tests:                    # case 2 fallback and coverage: test -> kwarg with the key columns
  unique: column_name
  dbt_utils.unique_combination_of_columns: combination_of_columns
  dbt_expectations.expect_column_values_to_be_unique: column_name
  dbt_expectations.expect_compound_columns_to_be_unique: column_list
not_null_tests:                      # coverage: test name -> kwarg naming the column
  not_null: column_name
  dbt_expectations.expect_column_values_to_not_be_null: column_name
relationship_tests:                  # coverage, case 5: test name -> kwarg with the target column
  relationships: field
null_preserving_functions:           # upstream walk continues through these
  [upper, lower, trim, ltrim, rtrim, cast, round, abs, substr]
```

| Key | Default | Used by |
| --- | --- | --- |
| `dialect` | manifest `adapter_type` | Parsing; leave it out in dual-target projects so each manifest decides |
| `semantics` | `snowflake` | Case 44: `CONCAT` / `CONCAT_WS` are reported only under `snowflake` |
| `enabled_cases` | all nine | Which rules run. Turning case 2 off also turns the data profile off |
| `fail_on` | `missing, partially_covered, exception_expired` | Exit code 1 ([Reports](reports.md#exit-codes)) |
| `almost_unique_max_dup_ratio` | `0.01` | Case 2: a side is "one" when duplicated keys / distinct non-NULL keys ≤ this |
| `uniqueness_tests` | see above | Case 2 fallback (Phase 3) and case 2 coverage |
| `not_null_tests` | see above | Coverage of every case but 2; `suggest` uses the first entry |
| `relationship_tests` | see above | Case 5 coverage |
| `null_preserving_functions` | see above | The lineage walk continues through these. Any other expression stops it with origin `computed` |

Precedence for the settings that also have a flag:

```mermaid
flowchart LR
    A["command-line flag<br/>--dialect / --semantics / --fail-on"] -->|"else"| B["tripwire.yml"]
    B -->|"else"| C["default<br/>adapter_type / snowflake / missing,partially_covered,exception_expired"]
```

Notes:

- A mapping given in `tripwire.yml` *replaces* its default, so list the default tests next to
  your custom ones.
- Test names of package tests are `namespace.name` (e.g. `dbt_utils.unique_combination_of_columns`).
  The value is the kwarg that names the column(s); `column_name` means the column the test is
  attached to.
- `null_preserving_functions` matches every SQL name of a function case-insensitively:
  `substr` and `substring` parse to one function, `ltrim` / `rtrim` to `trim`. `cast` means
  plain `CAST` only, because `TRY_CAST` turns bad values into NULL.
- Model-specific exceptions do not belong here. They go in `tripwire_exceptions.yml` or in
  `meta.tripwire.exceptions` ([Exceptions](exceptions.md)).
