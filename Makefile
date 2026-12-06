FIXTURE_DIR := fixtures/dbt_fixture
DBT := uv run --directory $(FIXTURE_DIR) dbt
DBT_FLAGS := --profiles-dir . --project-dir .

TARGET_DIR := $(FIXTURE_DIR)/target
# Exceptions for the fixture in CI: the baseline of every planted finding, so CI fails only on
# findings a change introduces. The fixture's own default (tripwire_exceptions.yml in the
# fixture) stays absent, so tests and `scan` without --exceptions see every planted finding.
CI_EXCEPTIONS := ci/fixture_exceptions.yml
FAIL_ON := missing,partially_covered,exception_expired
REPORT_DIR := reports
TRIPWIRE_ARGS := --manifest $(TARGET_DIR)/manifest.json --catalog $(TARGET_DIR)/catalog.json \
                 --project-dir $(FIXTURE_DIR) --exceptions $(CI_EXCEPTIONS)

# Phase 7b: the PR gate scans only the models a change modifies, compared with the base
# branch's manifest in STATE_DIR (`make state-manifest BASE_DIR=<checkout of the base branch>`).
STATE_DIR := state
BASE_DIR :=

.PHONY: fixture check lint typecheck test clean scan scan-changed state-manifest ci-baseline

## Build the fixture artifacts (target/manifest.json, target/catalog.json) and its data.
## `dbt build` loads the seeds and builds every model with rows, so the case 2 data profile has
## data to measure and catalog.json has model columns. The fixture has no incremental models,
## so the compiled SQL is the same as on an empty database. `compile` runs last, so manifest.json
## keeps the compiled SQL of every model.
fixture:
	rm -f $(FIXTURE_DIR)/fixture.duckdb $(FIXTURE_DIR)/fixture.duckdb.wal
	$(DBT) deps $(DBT_FLAGS)
	$(DBT) seed $(DBT_FLAGS)
	$(DBT) build $(DBT_FLAGS)
	$(DBT) docs generate $(DBT_FLAGS)
	$(DBT) compile $(DBT_FLAGS)

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy

test:
	uv run pytest

check: lint typecheck test

## The CI gate: scan the fixture against the CI baseline; exit 1 on a new failing finding.
scan:
	uv run tripwire scan $(TRIPWIRE_ARGS) --fail-on $(FAIL_ON) \
	    --out $(REPORT_DIR)/tripwire-report.csv --out $(REPORT_DIR)/tripwire-report.json

## The PR gate on changed models only: `--select state:modified` against STATE_DIR.
scan-changed:
	uv run tripwire scan $(TRIPWIRE_ARGS) --fail-on $(FAIL_ON) \
	    --select state:modified --state $(STATE_DIR) \
	    --out $(REPORT_DIR)/tripwire-changed.csv --out $(REPORT_DIR)/tripwire-changed.json

## Parse the fixture of another checkout (BASE_DIR, e.g. the base branch) into STATE_DIR, the
## manifest `state:modified` compares against. `dbt parse` needs no database.
state-manifest:
	@test -n "$(BASE_DIR)" || { echo "BASE_DIR is required"; exit 2; }
	cd $(BASE_DIR)/$(FIXTURE_DIR) && \
	    uv run --project $(CURDIR) dbt deps --profiles-dir . --project-dir . && \
	    uv run --project $(CURDIR) dbt parse --profiles-dir . --project-dir . \
	        --target-path $(abspath $(STATE_DIR))

## Rebuild the CI baseline from scratch, e.g. after planting a new case in the fixture.
ci-baseline:
	rm -f $(CI_EXCEPTIONS)
	uv run tripwire baseline $(TRIPWIRE_ARGS)
	{ echo "# CI baseline for the fixture (\`make ci-baseline\`). Every planted finding of"; \
	  echo "# fixtures/dbt_fixture is accepted here, so the CI job (\`make scan\`) fails only on findings a"; \
	  echo "# change introduces. Regenerate it when a new case is planted in the fixture on purpose."; \
	  cat $(CI_EXCEPTIONS); } > $(CI_EXCEPTIONS).tmp && mv $(CI_EXCEPTIONS).tmp $(CI_EXCEPTIONS)

clean:
	rm -rf $(REPORT_DIR) $(STATE_DIR) $(FIXTURE_DIR)/target $(FIXTURE_DIR)/dbt_packages $(FIXTURE_DIR)/logs \
	       $(FIXTURE_DIR)/fixture.duckdb $(FIXTURE_DIR)/fixture.duckdb.wal
