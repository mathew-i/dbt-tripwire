"""Test inventory: uniqueness keys from tests and constraints."""

from pathlib import Path
from typing import Any

from tripwire.artifacts import load_artifacts
from tripwire.config import DEFAULT_UNIQUENESS_TESTS
from tripwire.tests_index import build_test_index


def _test(
    unique_id: str,
    name: str,
    node: str | None,
    column: str | None = None,
    *,
    namespace: str | None = None,
    kwargs: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
    depends_on: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "unique_id": unique_id,
        "resource_type": "test",
        "attached_node": node,
        "column_name": column,
        "test_metadata": {"name": name, "namespace": namespace, "kwargs": kwargs or {}},
        "config": {"severity": "ERROR", "where": None, "enabled": True, **(config or {})},
        "depends_on": {"nodes": depends_on or ([node] if node else [])},
    }


def _keys(index: Any, node: str) -> set[tuple[frozenset[str], str]]:
    return {(k.columns, k.source) for k in index.unique_keys(node, DEFAULT_UNIQUENESS_TESTS)}


def test_unique_keys_from_tests_and_constraints() -> None:
    manifest = {
        "nodes": {
            "t1": _test("t1", "unique", "model.p.a", "ID"),
            "t2": _test(
                "t2",
                "unique_combination_of_columns",
                "model.p.a",
                namespace="dbt_utils",
                kwargs={"combination_of_columns": ["x", "y"]},
            ),
            "t3": _test("t3", "unique", "model.p.a", "z", config={"where": "z > 0"}),
            "t4": _test("t4", "unique", "model.p.a", "w", config={"enabled": False}),
            "t5": _test("t5", "unique", "model.p.a", "v", config={"severity": "warn"}),
            "t6": _test("t6", "not_null", "model.p.a", "id"),
            "t7": _test("t7", "unique", None, "order_id", depends_on=["source.p.raw.orders"]),
            "singular": {"unique_id": "singular", "resource_type": "test"},
            "model.p.a": {
                "unique_id": "model.p.a",
                "resource_type": "model",
                "constraints": [{"type": "primary_key", "columns": ["pk1", "pk2"]}],
                "columns": {
                    "u": {"name": "u", "constraints": [{"type": "unique"}]},
                    "n": {"name": "n", "constraints": [{"type": "not_null"}]},
                },
            },
        }
    }
    index = build_test_index(manifest, "duckdb")
    assert _keys(index, "model.p.a") == {
        (frozenset({"id"}), "unique"),  # normalized to lower case on DuckDB
        (frozenset({"x", "y"}), "dbt_utils.unique_combination_of_columns"),
        (frozenset({"v"}), "unique"),  # severity: warn still states the grain
        (frozenset({"pk1", "pk2"}), "primary_key constraint"),
        (frozenset({"u"}), "unique constraint"),
    }
    # Source tests have no attached_node; the source comes from depends_on.
    assert _keys(index, "source.p.raw.orders") == {(frozenset({"order_id"}), "unique")}
    assert [t.name for t in index.for_column("model.p.a", "id")] == ["unique", "not_null"]


def test_snowflake_normalizes_to_upper_case() -> None:
    manifest = {"nodes": {"t": _test("t", "unique", "model.p.a", "id")}}
    index = build_test_index(manifest, "snowflake")
    assert _keys(index, "model.p.a") == {(frozenset({"ID"}), "unique")}


def test_fixture_unique_keys(target_dir: Path) -> None:
    artifacts = load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")
    keys = {
        node: {
            tuple(sorted(k.columns))
            for k in artifacts.tests.unique_keys(node, DEFAULT_UNIQUENESS_TESTS)
        }
        for node in artifacts.nodes
    }
    assert keys["model.tripwire_fixture.stg_orders"] == {("order_id",)}
    assert keys["model.tripwire_fixture.stg_customers"] == {("customer_id",)}
    assert keys["model.tripwire_fixture.stg_payments"] == {("payment_id",)}
    assert keys["source.tripwire_fixture.shop.orders"] == {("order_id",)}
    assert keys["model.tripwire_fixture.stg_refunds"] == set()
