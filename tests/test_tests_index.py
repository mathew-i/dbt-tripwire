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


# ------------------------------------------------------------------------ Phase 6: coverage


def test_weak_reasons_and_disabled_tests() -> None:
    disabled = _test("d", "not_null", None, "fee")
    disabled["test_metadata"]["kwargs"] = {
        "column_name": "fee",
        "model": "{{ get_where_subquery(source('raw', 'orders')) }}",
    }
    disabled["depends_on"] = {"nodes": []}  # dbt does not resolve disabled nodes
    manifest = {
        "nodes": {
            "t1": _test("t1", "not_null", "model.p.a", "x", config={"severity": "warn"}),
            "t2": _test("t2", "not_null", "model.p.a", "y", config={"where": "y > 0"}),
            "t3": _test("t3", "not_null", "model.p.a", "z"),
        },
        "sources": {
            "source.p.raw.orders": {
                "unique_id": "source.p.raw.orders",
                "source_name": "raw",
                "name": "orders",
                "resource_type": "source",
            }
        },
        "disabled": {"d": [disabled]},
    }
    index = build_test_index(manifest, "duckdb")
    names = {"not_null": "column_name"}
    assert [t.weak_reason for t in index.column_tests("model.p.a", "x", names)] == ["severity warn"]
    assert [t.weak_reason for t in index.column_tests("model.p.a", "y", names)] == ["where"]
    assert [t.weak_reason for t in index.column_tests("model.p.a", "z", names)] == [""]
    (fee,) = index.column_tests("source.p.raw.orders", "fee", names)
    assert (fee.enabled, fee.weak_reason) == (False, "disabled")
    # A disabled test never counts as uniqueness evidence.
    assert index.unique_keys("source.p.raw.orders", DEFAULT_UNIQUENESS_TESTS) == []


def test_constraints_know_whether_the_contract_is_enforced() -> None:
    def model(uid: str, enforced: bool) -> dict[str, Any]:
        return {
            "unique_id": uid,
            "resource_type": "model",
            "config": {"contract": {"enforced": enforced}},
            "columns": {"id": {"name": "id", "constraints": [{"type": "not_null"}]}},
        }

    manifest = {
        "nodes": {"model.p.a": model("model.p.a", True), "model.p.b": model("model.p.b", False)}
    }
    index = build_test_index(manifest, "duckdb")
    assert [c.weak_reason for c in index.constraints_for("model.p.a")] == [""]
    assert [c.weak_reason for c in index.constraints_for("model.p.b")] == ["contract not enforced"]


def test_relationships_test_knows_its_related_node() -> None:
    test = _test(
        "r",
        "relationships",
        "model.p.payments",
        "order_id",
        kwargs={"to": "ref('orders')", "field": "order_id"},
        depends_on=["model.p.orders", "model.p.payments"],
    )
    index = build_test_index({"nodes": {"r": test}}, "duckdb")
    (record,) = index.for_node("model.p.payments")
    assert record.related_nodes == ("model.p.orders",)


def test_fixture_disabled_test_is_indexed(target_dir: Path) -> None:
    artifacts = load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")
    (test,) = artifacts.tests.for_column("source.tripwire_fixture.shop.orders", "shipping_fee")
    assert (test.name, test.weak_reason) == ("not_null", "disabled")
