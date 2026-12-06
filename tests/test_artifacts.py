"""Phase 1: loading artifacts and mapping relations to nodes."""

from pathlib import Path

import pytest

from tripwire.artifacts import Artifacts, Node, RelationLookup, load_artifacts, normalize_relation
from tripwire.parsing import ParseResult, parse_artifacts


@pytest.fixture(scope="module")
def artifacts(target_dir: Path) -> Artifacts:
    return load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")


@pytest.fixture(scope="module")
def parsed(artifacts: Artifacts) -> ParseResult:
    return parse_artifacts(artifacts)


def _node(unique_id: str, resource_type: str, relation: str) -> Node:
    return Node(
        unique_id=unique_id,
        name=unique_id.rsplit(".", 1)[-1],
        resource_type=resource_type,
        relation_name=relation,
        compiled_code=None,
        language=None,
        depends_on=(),
    )


def test_normalize_relation() -> None:
    assert normalize_relation('"Fixture"."Main"."Orders"', "duckdb") == (
        "fixture",
        "main",
        "orders",
    )
    assert normalize_relation("db.sch.orders", "snowflake") == ("DB", "SCH", "ORDERS")
    assert normalize_relation('db."Sch".orders', "snowflake") == ("DB", "Sch", "ORDERS")


def test_shared_relation_prefers_dependency_then_rank() -> None:
    lookup = RelationLookup("duckdb")
    lookup.add(_node("seed.p.orders", "seed", '"db"."raw"."orders"'))
    lookup.add(_node("source.p.shop.orders", "source", '"db"."raw"."orders"'))
    key = ("db", "raw", "orders")
    assert lookup.resolve(key) == "source.p.shop.orders"
    assert lookup.resolve(key, depends_on=["seed.p.orders"]) == "seed.p.orders"
    assert lookup.resolve(("db", "raw", "missing")) is None


def test_loads_nodes_and_metadata(artifacts: Artifacts) -> None:
    assert artifacts.dialect == "duckdb"
    kinds = {n.resource_type for n in artifacts.nodes.values()}
    assert kinds == {"model", "source", "seed"}
    fct = artifacts.nodes["model.tripwire_fixture.fct_orders"]
    assert fct.compiled_code
    assert "model.tripwire_fixture.stg_customers" in fct.depends_on
    assert fct.config["materialized"] == "table"


def test_schema_has_models_and_sources(artifacts: Artifacts) -> None:
    tables = artifacts.schema["fixture"]
    assert "customer_id" in tables["main"]["fct_orders"]
    assert "customer_id" in tables["raw"]["orders"]


def test_every_fixture_sql_model_is_parsed(parsed: ParseResult) -> None:
    not_analyzable = {(i.node.unique_id, i.reason) for i in parsed.not_analyzable}
    assert not_analyzable == {("model.tripwire_fixture.py_order_counts", "python model")}
    assert len(parsed.parsed) == 15


def test_every_table_maps_to_a_dependency(artifacts: Artifacts, parsed: ParseResult) -> None:
    for model in parsed.parsed:
        assert model.tables, model.node.unique_id
        for table in model.tables:
            unique_id = artifacts.relations.resolve_table(table, model.node.depends_on)
            assert unique_id is not None, (model.node.unique_id, table.sql())
            assert unique_id in model.node.depends_on, (model.node.unique_id, unique_id)


def test_staging_reads_sources_not_seeds(artifacts: Artifacts, parsed: ParseResult) -> None:
    stg = next(m for m in parsed.parsed if m.node.name == "stg_orders")
    (table,) = stg.tables
    assert artifacts.relations.resolve_table(table, stg.node.depends_on) == (
        "source.tripwire_fixture.shop.orders"
    )
