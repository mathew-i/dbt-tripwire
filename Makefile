FIXTURE_DIR := fixtures/dbt_fixture
DBT := uv run --directory $(FIXTURE_DIR) dbt
DBT_FLAGS := --profiles-dir . --project-dir .

.PHONY: fixture check lint typecheck test clean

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

clean:
	rm -rf $(FIXTURE_DIR)/target $(FIXTURE_DIR)/dbt_packages $(FIXTURE_DIR)/logs \
	       $(FIXTURE_DIR)/fixture.duckdb $(FIXTURE_DIR)/fixture.duckdb.wal
