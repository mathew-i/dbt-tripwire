# Exceptions and baseline

Some findings are acceptable, for example when a column can never be NULL for business reasons
that no test expresses. Others exist today and cannot be fixed right away. Exceptions record
both, with a reason, so the scan fails only on what nobody has looked at.

## Where exceptions live

In `tripwire_exceptions.yml` at the root of the dbt project. `--exceptions` picks another
file. The project directory is `--project-dir`, by default the parent of the manifest's
directory.

```yaml
exceptions:
  - case: 21
    model: fct_orders          # node name or unique_id
    column: discount           # optional; without it the whole case in the model
    fingerprint: 3f9a1c2e      # optional; ties the exception to one expression
    reason: "discount defaults to 0 in stg_orders, NULL is impossible"   # required
    owner: aga                 # optional
    expires: 2027-06-30        # optional; valid through this day
```

The same entries can also live in a model's yml under `meta: {tripwire: {exceptions: [...]}}`,
so they move with the model. There, `model` defaults to that model:

```yaml
models:
  - name: fct_orders
    config:
      meta:
        tripwire:
          exceptions:
            - case: 21
              column: discount
              reason: "discount defaults to 0 upstream"
```

An entry without a `reason`, or with an unknown key, stops the scan (exit 2) with the file and
line. Duplicate entries produce a warning.

## Matching

```mermaid
flowchart TD
    F["failing finding<br/>(missing, partially_covered, weakly_covered)"] --> A{"entry with its<br/>fingerprint?"}
    A -->|yes| D["that entry decides"]
    A -->|no| B{"entry with model +<br/>case + column?"}
    B -->|yes| D
    B -->|no| C{"entry with<br/>model + case?"}
    C -->|yes| D
    C -->|no| K["keeps its coverage status"]
    D --> E{"past expires?"}
    E -->|no| EX["exception (accepted)"]
    E -->|yes| EXP["exception_expired (fails again)"]
```

- The most specific entry decides: fingerprint, then model + case + column, then model + case.
  An entry with a fingerprint matches only by fingerprint.
- `covered` findings need no exception and are not matched. So once a test is added, the
  entry becomes `exception_orphaned`.
- An entry that matches no finding (the code was fixed, moved or got a test) is
  `exception_orphaned`. It does not fail by default; add `exception_orphaned` to `--fail-on`
  to keep the file clean.
- With `--select`, only entries for selected models are applied or reported as orphaned.

## Fingerprints

The fingerprint is a short hash of the model, the case, the column names and the normalized SQL
of the matched expression. Reformatting the SQL keeps it, while changing the expression changes
it. `scan` shows it per finding, and reports carry it in the `fingerprint` column. Use it,
rather than the per-report `finding_id`, to track a finding over time.

## Baseline

```sh
tripwire baseline
tripwire baseline --select tag:finance   # only the selected models' findings
```

`baseline` appends every current failing finding (`missing`, `partially_covered`) to the
exceptions file. Each entry gets its fingerprint and the reason `baseline YYYY-MM`. Existing
entries and comments are kept, and findings with an expired exception are not renewed. After
it, `scan` reports 0 failing findings, and only new expressions fail.

```mermaid
sequenceDiagram
    actor T as Team
    participant TW as tripwire
    participant X as tripwire_exceptions.yml
    participant CI as CI
    T->>TW: tripwire baseline (once)
    TW->>X: append entries (fingerprint, "baseline 2026-12")
    T->>X: review, replace reasons, add owners / expires
    T->>CI: commit
    loop every PR
        CI->>TW: tripwire scan
        TW-->>CI: PASS unless a new failing finding<br/>or an expired exception
    end
```

The baseline is a starting point, not a decision. Review its entries over time: replace
`baseline …` with a real reason, add `owner` and `expires`, or fix the finding and delete the
entry.

## Exceptions for untestable findings

When a column is read from the nullable side of an outer join in the finding model itself, no
upstream test can cover it. `tripwire suggest` prints an exception entry with an empty
`reason` for such findings. The scan refuses the entry until someone writes why the finding is
acceptable. Otherwise, fix the SQL, e.g. with `COALESCE`.
