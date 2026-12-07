# Getting started

Tripwire is a Python CLI next to dbt, not a dbt package. Install it in the environment where
dbt runs. It reads dbt artifacts with manifest schema v12 (dbt-core 1.8 and later; checked on
1.10 and 1.12) and does not change the project's models. `tripwire init` writes two files,
`tripwire.yml` and `tripwire_exceptions.yml`, and deleting them removes tripwire again.

## Requirements

| What | Why |
| --- | --- |
| Python 3.11+ | Runtime |
| dbt-core 1.8+ and the project's adapter (`dbt-duckdb`, `dbt-snowflake`) in the same environment | Produce the artifacts; `--select` runs `dbt ls`; on Snowflake the data profile runs `dbt show` |
| `target/manifest.json` with compiled SQL | `dbt compile` (or `dbt docs generate`, which compiles too) |
| `target/catalog.json` | `dbt docs generate`, after the tables exist (`dbt run --empty` is enough) |
| git | Only for `--changed-only` and the pre-commit hook |

## Install

```sh
uv add --dev "dbt-tripwire @ git+https://<git host>/<org>/dbt-tripwire"
# or
pip install "dbt-tripwire @ git+https://<git host>/<org>/dbt-tripwire"
```

## Set up a project

```mermaid
flowchart TD
    A["Install dbt-tripwire<br/>next to dbt"] --> B["dbt deps"]
    B --> C["Build the tables<br/>dbt build or dbt run --empty"]
    C --> D["dbt docs generate<br/>(catalog.json)"]
    D --> E["dbt compile<br/>(manifest.json)"]
    E --> F["tripwire init"]
    F --> G["tripwire scan"]
    G --> H{"Existing findings<br/>to accept for now?"}
    H -->|yes| I["tripwire baseline<br/>commit tripwire_exceptions.yml"]
    H -->|no| J["Fix or add tests<br/>(tripwire suggest)"]
    I --> K["tripwire init --ci github<br/>CI fails only on new findings"]
    J --> K
```

Pick the column for your project:

| Step | DuckDB project | Snowflake project | DuckDB dev + Snowflake prod |
| --- | --- | --- | --- |
| Artifacts | `dbt deps`, `dbt build` (or `dbt run --empty`), `dbt docs generate`, `dbt compile` | the same against a dev or CI schema: `dbt run --empty --target <ci>` creates the tables without data | as for DuckDB, on the DuckDB target |
| Set up | `tripwire init` | `tripwire init` | `tripwire init` |
| `tripwire.yml` | `dialect: duckdb`, `semantics: duckdb` | `dialect: snowflake`, `semantics: snowflake` | no `dialect` (each manifest's adapter decides), `semantics: snowflake` |
| Scan | `tripwire scan` | `tripwire scan --target <ci> --no-profile` (the profile needs rows and costs credits) | `tripwire scan` in PRs; the Snowflake manifest on a schedule |
| Credentials in CI | none | key-pair auth for a CI schema, as secrets | Snowflake secrets only for the scheduled job |
| CI | `tripwire init --ci github` | `tripwire init --ci github` | `tripwire init --ci github` |

The case 2 data profile needs rows: on DuckDB build with data (`dbt build`) to use it. With
`--empty` it falls back to tests and SQL shape, and the findings are marked "not profiled".

## `tripwire init`

```sh
tripwire init                       # in the dbt project root
tripwire init --semantics snowflake # override the detection
tripwire init --ci github           # also write .github/workflows/tripwire.yml
```

`init` reads `dbt_project.yml`, the latest `manifest.json` (from the project's `target-path`;
run `dbt compile` first, or pass `--dialect`) and the project's profile in `profiles.yml`.

```mermaid
flowchart TD
    A["dbt_project.yml<br/>profile, target-path"] --> D
    B["manifest.json<br/>metadata.adapter_type"] --> D
    C["profiles.yml<br/>adapter type of each target"] --> D
    D{"DuckDB and Snowflake<br/>targets in the profile?"}
    D -->|yes| DUAL["dual<br/>no dialect, semantics: snowflake"]
    D -->|no| E{"adapter / --dialect"}
    E -->|duckdb| DUCK["duckdb<br/>dialect: duckdb, semantics: duckdb"]
    E -->|snowflake| SNOW["snowflake<br/>dialect: snowflake, semantics: snowflake"]
    E -->|other| OTHER["other (not tested)<br/>dialect: adapter, semantics: snowflake"]
```

- In a **dual** project, `tripwire.yml` leaves `dialect` out, so a DuckDB manifest is read as
  DuckDB and a Snowflake manifest as Snowflake.
- `--dialect` and `--semantics` override the detection.
- An existing `tripwire.yml` is kept unless you pass `--force`. The exceptions file is never
  replaced.
- Without a manifest, `init` exits 2 unless `--dialect` is given.

`semantics` decides where DuckDB and Snowflake treat NULL differently. Case 44 reports `CONCAT`
only under `snowflake`, because DuckDB's `CONCAT` skips NULL arguments (see
[case 44](cases/case-44-concat-nullable.md)). Without the setting, tripwire uses `snowflake`,
which reports more.

## Artifact checks

`scan`, `baseline` and `suggest` stop with exit code 2 and print the command to run when:

- `manifest.json` is missing (`dbt compile`) or its schema is not v12. For dbt older than
  1.8, upgrade dbt; for a newer schema, upgrade tripwire.
- `catalog.json` is missing, or it is older than `manifest.json` and misses some of its
  models, which means it was generated for an older state of the project. Build the tables
  (`dbt run --empty` is enough) and run `dbt docs generate`.

```mermaid
flowchart TD
    A{"catalog.json exists?"} -->|no| E1["exit 2:<br/>build tables, dbt docs generate"]
    A -->|yes| B{"every built model<br/>of the manifest in it?"}
    B -->|yes| OK["OK"]
    B -->|no| C{"catalog older<br/>than manifest?"}
    C -->|yes| E2["exit 2: stale catalog"]
    C -->|no| W["warning: models never built<br/>are not analyzable"]
```

A catalog older than the manifest that lists every model is fine: the usual order is
`dbt docs generate`, then `dbt compile`.

## CI templates

`tripwire init --ci github` writes `.github/workflows/tripwire.yml` in the repository root.
When the dbt project is in a subdirectory, the workflow sets `working-directory`. It installs
with `uv sync --locked` when the repository has `uv.lock`, else with
`pip install -r requirements.txt`, which must list dbt-core, the adapter and dbt-tripwire.

Each job runs:

1. `dbt deps`;
2. `dbt run --empty`, which builds the tables without data (DuckDB also loads the seeds);
3. `dbt docs generate --no-compile`, which writes `catalog.json`;
4. `dbt compile --full-refresh`, which keeps `is_incremental()` false in the compiled SQL;
5. `tripwire scan`.

Then it uploads the CSV and JSON reports.

| Project | Jobs | Database |
| --- | --- | --- |
| DuckDB | `tripwire` on every PR | An empty DuckDB file. Uses the project's `profiles.yml` if it is in the repository, else a generated one. No credentials |
| Snowflake | `tripwire` on every PR | A dedicated CI schema; a generated profile with key-pair auth from the secrets `SNOWFLAKE_ACCOUNT`, `SNOWFLAKE_USER`, `SNOWFLAKE_PRIVATE_KEY`, `SNOWFLAKE_ROLE`, `SNOWFLAKE_WAREHOUSE`, `SNOWFLAKE_DATABASE`, `SNOWFLAKE_SCHEMA`. Runs one at a time; `--no-profile` |
| Dual | `tripwire-duckdb` on PRs, `tripwire-snowflake` weekly and on manual dispatch | DuckDB as above in PRs; Snowflake as above on schedule |

Sources must exist in the CI database, because `dbt run --empty` reads them with zero rows.
The templates fail on every failing finding that is not in `tripwire_exceptions.yml`. Run
`tripwire baseline` once and commit the file, so CI fails only on new findings.

To scan only the models a PR changes, add `--select state:modified --state <dir>` with the
base branch's manifest in `<dir>` (see [Usage: model selection](usage.md#model-selection)).

## Pre-commit hook

The repository ships `.pre-commit-hooks.yaml` with two hooks. Both scan only the models whose
`.sql` files are staged (`tripwire scan --changed-only`):

```yaml
repos:
  - repo: https://<git host>/<org>/dbt-tripwire
    rev: <tag or commit>
    hooks:
      - id: tripwire            # scans target/manifest.json as it is
      # - id: tripwire-compile  # runs `dbt compile` first, so the scan sees the change
```

Both hooks use `language: system`, so tripwire and dbt come from the project's environment.
The scan reads compiled SQL, so `tripwire` warns when a staged file is newer than
`manifest.json`; `tripwire-compile` compiles first. For a dbt project below the repository
root, add `args: [--project-dir, <dir>, --manifest, <dir>/target/manifest.json, --catalog,
<dir>/target/catalog.json]`.

## Removing tripwire

Uninstall the package and delete `tripwire.yml`, `tripwire_exceptions.yml` and, if you
created it, `.github/workflows/tripwire.yml`. Tripwire writes nothing else into the project.
The scan's `dbt ls` and `dbt show` calls use temporary target and log directories.
