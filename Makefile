FIXTURE_DIR := fixtures/dbt_fixture
DBT := uv run --directory $(FIXTURE_DIR) dbt
DBT_FLAGS := --profiles-dir . --project-dir .

.PHONY: fixture check lint typecheck test clean

## Build the fixture artifacts (target/manifest.json, target/catalog.json) on an empty DuckDB file.
## `dbt run --empty` creates every model with zero rows, so catalog.json has model columns too.
fixture:
	rm -f $(FIXTURE_DIR)/fixture.duckdb $(FIXTURE_DIR)/fixture.duckdb.wal
	$(DBT) deps $(DBT_FLAGS)
	$(DBT) seed $(DBT_FLAGS)
	$(DBT) compile $(DBT_FLAGS)
	$(DBT) run --empty $(DBT_FLAGS)
	$(DBT) docs generate $(DBT_FLAGS)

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
