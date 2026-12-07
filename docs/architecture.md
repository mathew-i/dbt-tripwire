# Architecture

Tripwire is a single Python package (`src/tripwire`) with a Typer CLI. It reads dbt artifacts,
parses the compiled SQL with [sqlglot](https://github.com/tobymao/sqlglot), runs one rule per
case over the parsed trees, walks every finding column upstream, looks for tests on the way,
applies exceptions and writes a report. Everything except the case 2 data profile works on
artifacts alone, without a database.

## Pipeline

One `tripwire scan` runs these steps (`_run()` in [`cli.py`](../src/tripwire/cli.py)):

```mermaid
flowchart TD
    subgraph inputs["Inputs"]
        M["manifest.json<br/>(compiled SQL, tests, lineage)"]
        C["catalog.json<br/>(column names and types)"]
        Y["tripwire.yml"]
        X["tripwire_exceptions.yml<br/>+ meta.tripwire.exceptions"]
    end

    M & C --> L["1. Load artifacts<br/>artifacts.py<br/>schema check, catalog check"]
    Y --> CFG["config.py"]
    L --> S{"--select?"}
    S -->|yes| DBT["2. dbt ls<br/>selection.py"]
    S -->|no| P
    DBT --> P["3. Parse + qualify every model<br/>parsing.py"]
    P --> R["4. Rules on selected models<br/>rules/c01 … c58"]
    P --> CARD["Cardinality (case 2)<br/>cardinality.py + profile.py"]
    P --> LIN["Lineage<br/>lineage.py"]
    CARD --> R
    LIN --> R
    R --> COV["5. Coverage<br/>coverage.py + tests_index.py"]
    COV --> EXC["6. Exceptions<br/>exceptions.py"]
    X --> EXC
    EXC --> OUT["7. Report, exit code<br/>report.py / suggest.py"]
    CFG -.-> R & COV & CARD & OUT
```

1. **Load** (`artifacts.py`). Reads the manifest and the catalog and checks them: the manifest
   schema must be v12 (dbt-core 1.8+), and a catalog older than the manifest must still list
   every model. It builds a `Node` per model, source, seed and snapshot, a `RelationLookup`
   from relation names (`"db"."schema"."table"`) to nodes, the schema dict
   `{db: {schema: {table: {column: type}}}}` for sqlglot, and the test index.
2. **Select** (`selection.py`, only with `--select` & co.). Asks `dbt ls` which models
   match. The selection narrows only the models the rules run on.
3. **Parse** (`parsing.py`). Every model and snapshot is parsed with the dialect,
   identifiers are normalized, and the tree is qualified against the catalog, so every column
   carries its table and `SELECT *` is expanded. Python models, parse errors and unresolved
   columns go to the *not analyzable* list instead of stopping the scan.
4. **Detect** (`rules/`). Each rule gets a `ModelContext` (the raw and qualified tree,
   relations, dialect, semantics, cardinality, lineage) and returns findings. Finding columns
   are traced upstream right away (`ctx.finding_columns()`).
5. **Coverage** (`coverage.py`). For every path of every finding column, it looks for a
   sufficient test between the relation the finding reads and the origin.
6. **Exceptions** (`exceptions.py`). The most specific matching entry turns a failing
   finding into `exception` or `exception_expired`. Entries that match nothing are
   `exception_orphaned`.
7. **Report** (`report.py`). The table, the summary per case and status, CSV / JSON files and
   the exit code. `suggest.py` turns the same result into yml test snippets.

## Modules

```mermaid
flowchart LR
    cli["cli.py<br/>Typer commands"] --> init["init.py"]
    cli --> artifacts["artifacts.py"]
    cli --> selection["selection.py"]
    cli --> parsing["parsing.py"]
    cli --> rules["rules/"]
    cli --> coverage["coverage.py"]
    cli --> exceptions["exceptions.py"]
    cli --> report["report.py"]
    cli --> suggest["suggest.py"]
    cli --> profile["profile.py"]
    rules --> cardinality["cardinality.py"]
    rules --> lineage["lineage.py"]
    cardinality --> profile
    cardinality --> tests_index["tests_index.py"]
    coverage --> tests_index
    artifacts --> tests_index
    parsing --> artifacts
    rules --> sqlutil["sqlutil.py"]
    lineage --> sqlutil
    cardinality --> sqlutil
    config["config.py"] -.-> cli & rules & coverage & lineage & cardinality & suggest
```

| Module | Responsibility |
| --- | --- |
| [`cli.py`](../src/tripwire/cli.py) | Commands `scan`, `baseline`, `suggest`, `init`; the shared `_run()` pipeline; log lines; exit codes |
| [`init.py`](../src/tripwire/init.py) | `tripwire init`: detects dialect, semantics and project kind; writes `tripwire.yml`, the exceptions file and the CI workflow |
| [`artifacts.py`](../src/tripwire/artifacts.py) | Loads and checks `manifest.json` / `catalog.json`; `Node`, `RelationLookup`, schema dict |
| [`config.py`](../src/tripwire/config.py) | `tripwire.yml` model (pydantic): dialect, semantics, cases, `fail_on`, test mappings, allowlist |
| [`selection.py`](../src/tripwire/selection.py) | `--select`, `--exclude`, `--selector`, `--state`, `--changed-only` through `dbt ls` and git |
| [`parsing.py`](../src/tripwire/parsing.py) | Parses, normalizes and qualifies compiled SQL; collects not analyzable models |
| [`rules/`](../src/tripwire/rules/) | One module per case (`c01_join_null.py` … `c58_partition_nullable.py`), shared `base.py` and `helpers.py` |
| [`cardinality.py`](../src/tripwire/cardinality.py) | Case 2: decides the "one" side of each join (profile, then tests, then SQL shape) |
| [`profile.py`](../src/tripwire/profile.py) | Case 2 data profile: builds the count query; DuckDB and `dbt show` backends |
| [`lineage.py`](../src/tripwire/lineage.py) | Walks a column upstream through scopes and models to its origin; memoized |
| [`tests_index.py`](../src/tripwire/tests_index.py) | Inventory of generic tests and contract constraints per node and column; weak test detection |
| [`coverage.py`](../src/tripwire/coverage.py) | Coverage per path, column and finding |
| [`exceptions.py`](../src/tripwire/exceptions.py) | Exceptions file and `meta` entries, matching, fingerprints, baseline writer |
| [`report.py`](../src/tripwire/report.py) | CSV, JSON, summary table, exit codes |
| [`suggest.py`](../src/tripwire/suggest.py) | yml snippets with the missing tests, grouped by yml file |
| [`sqlutil.py`](../src/tripwire/sqlutil.py) | Small sqlglot helpers shared by rules, lineage and cardinality |
| [`templates/github/`](../src/tripwire/templates/github/) | GitHub Actions templates for DuckDB, Snowflake and dual-target projects |

## Data model

```mermaid
classDiagram
    class Finding {
        case: int
        model: str
        snippet: str
        expression: str
        note: str
        fingerprint
        status
        coverage_status
    }
    class FindingColumn {
        column: str
        relation: str
        role: str
        group: str
    }
    class Origin {
        node: str
        column: str
        kind: str
        path
    }
    class ColumnCoverage {
        status
        paths
    }
    class PathCoverage {
        status
        test: TestHit
        weak: TestHit[]
    }
    class TestHit {
        name
        node
        column
        test_id
    }
    class LoadedException {
        entry: ExceptionEntry
        source
    }
    Finding "1" *-- "1..*" FindingColumn : columns
    Finding "1" *-- "0..*" FindingColumn : related
    FindingColumn "1" *-- "1..*" Origin : origins
    FindingColumn "1" *-- "0..1" ColumnCoverage : coverage
    ColumnCoverage "1" *-- "1..*" PathCoverage : paths
    PathCoverage --> "0..1" TestHit
    Finding ..> LoadedException : matched by
```

- A **`Finding`** is one pattern occurrence. Its `fingerprint` hashes the model, the case,
  the column names and the normalized SQL of the expression, so reformatting keeps it.
- A **`FindingColumn`** is one column in the pattern, with the relation the model reads it
  from and its role. `related` holds columns that matter for coverage but are not reported
  as part of the pattern (the right join key of case 5, needed for `relationships`).
- An **`Origin`** is where the walk stopped, with the path of `(node, column name)` pairs.
- **Coverage** is computed per origin path, combined per column (worst path) and per finding.

## The scan, step by step

```mermaid
sequenceDiagram
    actor U as User / CI
    participant CLI as cli.scan
    participant A as artifacts
    participant SEL as selection (dbt ls)
    participant P as parsing
    participant R as rules
    participant LIN as lineage
    participant CAR as cardinality
    participant DB as DuckDB / dbt show
    participant COV as coverage
    participant EX as exceptions
    participant REP as report

    U->>CLI: tripwire scan [--select …]
    CLI->>A: load_artifacts(manifest, catalog)
    A-->>CLI: Artifacts (nodes, schema, tests) or exit 2
    opt --select / --changed-only
        CLI->>SEL: select_models()
        SEL-->>CLI: selected unique_ids
    end
    CLI->>P: parse_artifacts() (whole project)
    P-->>CLI: parsed + not analyzable
    loop every selected model
        CLI->>R: detect_model()
        R->>CAR: one side of each join? (case 2)
        CAR->>DB: one count query per model (cached)
        DB-->>CAR: duplicates / uniques
        R->>LIN: trace(column)
        LIN-->>R: origins (memoized)
    end
    R-->>CLI: findings
    CLI->>COV: apply(findings)
    CLI->>EX: apply_exceptions(findings)
    CLI->>REP: table, summary, CSV / JSON
    REP-->>U: exit 0 / 1 (2 on errors)
```

## Design decisions

| Decision | Why |
| --- | --- |
| Read artifacts, not the project files | Macros, `ref()`, ephemeral models and `adapter.dispatch` are already expanded in `compiled_code` |
| Always qualify against `catalog.json` | Without the catalog's columns, `SELECT *` is not expanded and unprefixed columns cannot be resolved, so rules would silently miss findings |
| Keep the raw and the qualified tree | `qualify()` rewrites SQL (Snowflake `NOT IN (subquery)` becomes `<> ALL (subquery)`); rules that need the original shape use the raw tree |
| Own scope walk instead of `sqlglot.lineage()` | `lineage()` re-qualifies on every call and hides the scope a column is read in, which the outer join and filter stops need |
| Selection filters only the rules | Lineage, tests, profile and exceptions see the whole project, so a finding is identical in a full and in a selected scan |
| Data profile first for case 2 | Tests and SQL shape miss "almost unique" keys and keys that are unique by data only; the profile measures them |
| Settings in `tripwire.yml`, not in code | Teams tune allowlists, sufficient tests and thresholds without a release |
| Pinned sqlglot | Its AST changes between minor versions; upgrades are deliberate and re-run the fixture suite |
| The fixture is the contract | Every planted case and safe form is in `expected_findings.yml`; a bug found in a real project becomes a planted case first |

## Error handling

| Situation | Behaviour |
| --- | --- |
| Missing or unsupported manifest, missing or stale catalog, invalid `tripwire.yml` or exceptions file | Exit 2 with the file, the reason and the fix command |
| Model that does not parse or qualify, Python model | Listed under *Not analyzable*; the scan continues; lineage stops there with origin `not_analyzable` |
| Data profile cannot connect or the relation is empty | `Profile: unavailable (…)`; case 2 falls back to tests and SQL shape and marks findings "not profiled" |
| `dbt` missing or `dbt ls` fails (selection) | Exit 2 with dbt's stderr |
