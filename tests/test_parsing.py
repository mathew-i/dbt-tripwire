"""Phase 1: parsing and qualification of model SQL."""

from typing import Any

import pytest
from sqlglot import exp

from tripwire.artifacts import Node
from tripwire.parsing import (
    NotAnalyzable,
    ParsedModel,
    make_schema,
    parse_node,
    parse_sql,
    physical_tables,
    qualify_sql,
)

SCHEMA: dict[str, Any] = {
    "db": {
        "main": {
            "orders": {"order_id": "INTEGER", "customer_id": "INTEGER", "amount": "DECIMAL"},
            "customers": {"customer_id": "INTEGER", "country_code": "VARCHAR"},
        }
    }
}


def _qualify(sql: str, dialect: str = "duckdb") -> exp.Expr:
    return qualify_sql(parse_sql(sql, dialect), SCHEMA, dialect)


def _node(code: str | None, language: str = "sql") -> Node:
    return Node(
        unique_id="model.p.m",
        name="m",
        resource_type="model",
        relation_name='"db"."main"."m"',
        compiled_code=code,
        language=language,
        depends_on=(),
    )


def _columns(tree: exp.Expr) -> list[tuple[str, str]]:
    select = tree if isinstance(tree, exp.Select) else tree.find(exp.Select)
    assert isinstance(select, exp.Select)
    out = []
    for projection in select.expressions:
        column = projection.find(exp.Column)
        assert column is not None
        out.append((column.table, column.name))
    return out


def test_select_star_from_ref_is_expanded() -> None:
    tree = _qualify('select * from "db"."main"."orders"')
    assert not list(tree.find_all(exp.Star))
    assert _columns(tree) == [
        ("orders", "order_id"),
        ("orders", "customer_id"),
        ("orders", "amount"),
    ]


def test_select_star_through_cte_is_expanded() -> None:
    tree = _qualify('with o as (select * from "db"."main"."orders") select * from o')
    assert not list(tree.find_all(exp.Star))
    assert [name for _, name in _columns(tree)] == ["order_id", "customer_id", "amount"]


def test_unprefixed_column_in_join_resolves_to_correct_table() -> None:
    tree = _qualify(
        """
        select order_id, country_code
        from "db"."main"."orders" as o
        join "db"."main"."customers" as c on o.customer_id = c.customer_id
        """
    )
    assert _columns(tree) == [("o", "order_id"), ("c", "country_code")]


def test_tables_are_fully_qualified() -> None:
    tree = _qualify('with o as (select * from "db"."main"."orders") select * from o')
    tables = physical_tables(tree)
    assert [(t.catalog, t.db, t.name) for t in tables] == [("db", "main", "orders")]


def test_identifiers_are_normalized_for_snowflake() -> None:
    schema = {"DB": {"MAIN": {"ORDERS": {"ORDER_ID": "NUMBER"}}}}
    tree = qualify_sql(
        parse_sql("select order_id from db.main.orders", "snowflake"), schema, "snowflake"
    )
    column = tree.find(exp.Column)
    assert column is not None
    assert (column.table, column.name) == ("ORDERS", "ORDER_ID")


@pytest.mark.parametrize(
    ("code", "language", "reason"),
    [
        ("def model(dbt, session): ...", "python", "python model"),
        (None, "sql", "no compiled_code"),
        ("select from where (", "sql", "parse error"),
        ('select missing_col from "db"."main"."orders"', "sql", "qualify error"),
        ("select 1; select 2", "sql", "parse error"),
    ],
)
def test_not_analyzable(code: str | None, language: str, reason: str) -> None:
    result = parse_node(_node(code, language), make_schema(SCHEMA, "duckdb"), "duckdb")
    assert isinstance(result, NotAnalyzable)
    assert result.reason.startswith(reason)


def test_parse_node_keeps_raw_tree_unqualified() -> None:
    result = parse_node(
        _node('select * from "db"."main"."orders"'), make_schema(SCHEMA, "duckdb"), "duckdb"
    )
    assert isinstance(result, ParsedModel)
    assert result.raw.find(exp.Star) is not None
    assert result.tree.find(exp.Star) is None
