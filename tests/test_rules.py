"""Phase 2: detection rules on inline SQL. Each rule: the unsafe form is found, the safe is not."""

from typing import Any

import pytest

from tripwire.artifacts import Node, RelationLookup
from tripwire.parsing import ParsedModel, make_schema, parse_node
from tripwire.rules import Finding, Semantics, detect_model

SCHEMA: dict[str, Any] = {
    "db": {
        "main": {
            "orders": {
                "order_id": "INTEGER",
                "customer_id": "INTEGER",
                "amount": "DECIMAL(18,2)",
                "fee": "DECIMAL(18,2)",
                "status": "VARCHAR",
                "order_date": "DATE",
            },
            "customers": {
                "customer_id": "INTEGER",
                "first_name": "VARCHAR",
                "last_name": "VARCHAR",
                "country": "VARCHAR",
            },
            "payments": {"payment_id": "INTEGER", "order_id": "INTEGER", "method": "VARCHAR"},
        }
    }
}
SNOWFLAKE_SCHEMA: dict[str, Any] = {
    "DB": {
        "MAIN": {
            table.upper(): {c.upper(): t for c, t in cols.items()}
            for table, cols in SCHEMA["db"]["main"].items()
        }
    }
}

ORDERS = "source.p.raw.orders"
CUSTOMERS = "source.p.raw.customers"
PAYMENTS = "source.p.raw.payments"
MODEL = "model.p.m"


def _source(table: str, dialect: str) -> Node:
    relation = f"DB.MAIN.{table.upper()}" if dialect == "snowflake" else f'"db"."main"."{table}"'
    return Node(
        unique_id=f"source.p.raw.{table}",
        name=table,
        resource_type="source",
        relation_name=relation,
        compiled_code=None,
        language=None,
        depends_on=(),
    )


def detect(
    sql: str,
    case: int | None = None,
    dialect: str = "duckdb",
    semantics: Semantics = "snowflake",
) -> list[Finding]:
    schema = SNOWFLAKE_SCHEMA if dialect == "snowflake" else SCHEMA
    relations = RelationLookup(dialect)
    for table in SCHEMA["db"]["main"]:
        relations.add(_source(table, dialect))
    node = Node(MODEL, "m", "model", '"db"."main"."m"', sql, "sql", ())
    mapping = make_schema(schema, dialect)
    parsed = parse_node(node, mapping, dialect)
    assert isinstance(parsed, ParsedModel), parsed
    findings = detect_model(parsed, relations, mapping, dialect, semantics=semantics)
    return [f for f in findings if case is None or f.case == case]


def cols(finding: Finding) -> set[tuple[str, str, str]]:
    return {(c.column.lower(), c.relation, c.role) for c in finding.columns}


# ------------------------------------------------------------------ case 1: NULL in a join key


def test_c01_join_on_nullable_keys() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.customers c on o.customer_id = c.customer_id
    """
    (finding,) = detect(sql, 1)
    assert cols(finding) == {
        ("customer_id", ORDERS, "key_left"),
        ("customer_id", CUSTOMERS, "key_right"),
    }


def test_c01_roles_follow_the_joined_relation() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.customers c on c.customer_id = o.customer_id
    """
    (finding,) = detect(sql, 1)
    assert ("customer_id", CUSTOMERS, "key_right") in cols(finding)


@pytest.mark.parametrize(
    "on",
    [
        "o.customer_id is not distinct from c.customer_id",
        "coalesce(o.customer_id, -1) = coalesce(c.customer_id, -1)",
    ],
)
def test_c01_safe(on: str) -> None:
    sql = f"select o.order_id from db.main.orders o join db.main.customers c on {on}"
    assert detect(sql, 1) == []


def test_c01_ignores_correlated_predicate_and_literal_filter() -> None:
    sql = """
        select c.customer_id from db.main.customers c
        join db.main.orders o on o.customer_id = c.customer_id and o.status = 'PAID'
        where not exists (select 1 from db.main.payments p where p.order_id = o.order_id)
    """
    (finding,) = detect(sql, 1)
    assert finding.snippet == "o.customer_id = c.customer_id"


def test_c01_using_is_expanded() -> None:
    sql = "select order_id from db.main.orders join db.main.customers using (customer_id)"
    (finding,) = detect(sql, 1)
    assert {r for _, _, r in cols(finding)} == {"key_left", "key_right"}


# ------------------------------------------- case 2: fan-out (only the "one" side is reported)


def test_c02_reports_only_the_one_side() -> None:
    sql = """
        with per_order as (
            select order_id, count(*) as n from db.main.payments group by order_id
        )
        select o.order_id, p.n from db.main.orders o
        left join per_order p on o.order_id = p.order_id
    """
    (finding,) = detect(sql, 2)
    assert cols(finding) == {("order_id", PAYMENTS, "one_side_key")}
    assert (finding.one_side, finding.evidence) == ("right", "fallback_sql_shape")
    assert "group by" in finding.note


def test_c02_many_to_many_is_not_reported() -> None:
    sql = """
        select o.order_id from db.main.orders o
        left join db.main.payments p on o.order_id = p.order_id
    """
    assert detect(sql, 2) == []


def test_c02_cross_join_is_not_reported() -> None:
    assert detect("select 1 from db.main.orders o cross join db.main.customers c", 2) == []


# --------------------------------------------------- case 5: LEFT JOIN + right filter in WHERE


def test_c05_right_filter_in_where() -> None:
    sql = """
        select o.order_id from db.main.orders o
        left join db.main.payments p on o.order_id = p.order_id
        where p.method = 'card' and o.status = 'PAID'
    """
    (finding,) = detect(sql, 5)
    assert cols(finding) == {
        ("order_id", ORDERS, "join_key_left"),
        ("method", PAYMENTS, "filtered_right"),
    }
    assert finding.snippet == "WHERE p.method = 'card'"


def test_c05_is_not_null_still_filters() -> None:
    sql = """
        select o.order_id from db.main.orders o
        left join db.main.payments p on o.order_id = p.order_id
        where p.method is not null
    """
    assert len(detect(sql, 5)) == 1


@pytest.mark.parametrize(
    "where",
    [
        "p.payment_id is null",
        "coalesce(p.method, 'none') <> 'card'",
        "(p.method = 'card' or p.method is null)",
        "o.status = 'PAID'",
    ],
)
def test_c05_safe(where: str) -> None:
    sql = f"""
        select o.order_id from db.main.orders o
        left join db.main.payments p on o.order_id = p.order_id
        where {where}
    """
    assert detect(sql, 5) == []


def test_c05_inner_join_is_not_reported() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.payments p on o.order_id = p.order_id
        where p.method = 'card'
    """
    assert detect(sql, 5) == []


# ------------------------------------------------------------- case 13: NOT IN (subquery)

NOT_IN = """
    select customer_id from db.main.customers
    where customer_id not in (select customer_id from db.main.orders)
"""
NOT_IN_SAFE = """
    select customer_id from db.main.customers
    where customer_id not in (select customer_id from db.main.orders where customer_id is not null)
"""


@pytest.mark.parametrize("dialect", ["duckdb", "snowflake"])
def test_c13_not_in_subquery(dialect: str) -> None:
    (finding,) = detect(NOT_IN, 13, dialect=dialect)
    assert cols(finding) == {("customer_id", ORDERS, "subquery_column")}


def test_c13_snowflake_form_is_neq_all() -> None:
    (finding,) = detect(NOT_IN, 13, dialect="snowflake")
    assert "<> ALL" in finding.snippet


@pytest.mark.parametrize("dialect", ["duckdb", "snowflake"])
def test_c13_safe(dialect: str) -> None:
    assert detect(NOT_IN_SAFE, 13, dialect=dialect) == []
    not_exists = """
        select c.customer_id from db.main.customers c
        where not exists (select 1 from db.main.orders o where o.customer_id = c.customer_id)
    """
    assert detect(not_exists, 13, dialect=dialect) == []


def test_c13_not_in_list_is_not_case_13() -> None:
    assert detect("select 1 from db.main.orders where status not in ('A', 'B')", 13) == []


# ------------------------------------------------------- case 17: col <> 'X' on a nullable col


@pytest.mark.parametrize(
    "predicate",
    [
        "status <> 'CANCELLED'",
        "not (status = 'CANCELLED')",
        "status not in ('CANCELLED', 'RETURNED')",
        "upper(status) != 'CANCELLED'",
    ],
)
def test_c17_unsafe(predicate: str) -> None:
    (finding,) = detect(f"select order_id from db.main.orders where {predicate}", 17)
    assert cols(finding) == {("status", ORDERS, "filtered")}


@pytest.mark.parametrize(
    "predicate",
    [
        "(status <> 'CANCELLED' or status is null)",
        "coalesce(status, '') <> 'CANCELLED'",
        "status = 'PAID'",
        "status <> order_id",
    ],
)
def test_c17_safe(predicate: str) -> None:
    assert detect(f"select order_id from db.main.orders where {predicate}", 17) == []


def test_c17_in_having_qualify_and_on() -> None:
    sql = """
        select o.status, count(*) from db.main.orders o
        join db.main.customers c on o.customer_id = c.customer_id and c.country <> 'PL'
        group by o.status
        having o.status <> 'X'
    """
    found = {f.snippet for f in detect(sql, 17)}
    assert found == {"c.country <> 'PL'", "o.status <> 'X'"}


def test_c17_ignores_projection() -> None:
    sql = "select status <> 'X' as flag from db.main.orders"
    assert detect(sql, 17) == []


# --------------------------------------------------------------- cases 21, 22: a + b, a - b


@pytest.mark.parametrize(("case", "op"), [(21, "+"), (22, "-")])
def test_c21_c22_unsafe(case: int, op: str) -> None:
    (finding,) = detect(f"select amount {op} fee as x from db.main.orders", case)
    assert cols(finding) == {("amount", ORDERS, "operand"), ("fee", ORDERS, "operand")}


@pytest.mark.parametrize(("case", "op"), [(21, "+"), (22, "-")])
@pytest.mark.parametrize(
    "expression",
    [
        "coalesce(amount, 0) {op} coalesce(fee, 0)",
        "ifnull(amount, 0) {op} nvl(fee, 0)",
        "order_date {op} interval 1 day",
        "order_date {op} 1",
        "1 {op} 2",
    ],
)
def test_c21_c22_safe(case: int, op: str, expression: str) -> None:
    sql = f"select {expression.format(op=op)} as x from db.main.orders"
    assert detect(sql, case) == []


def test_c21_reports_only_unguarded_operand() -> None:
    (finding,) = detect("select coalesce(amount, 0) + fee as x from db.main.orders", 21)
    assert cols(finding) == {("fee", ORDERS, "operand")}


def test_c21_zeroifnull_is_a_guard() -> None:
    sql = "select zeroifnull(amount) + zeroifnull(fee) as x from db.main.orders"
    assert detect(sql, 21) == []
    assert detect(sql, 21, dialect="snowflake") == []


def test_c21_c22_mixed_chain_reports_each_operand_once() -> None:
    findings = detect("select amount + fee - order_id as x from db.main.orders")
    by_case = {f.case: cols(f) for f in findings if f.case in (21, 22)}
    assert by_case == {
        21: {("amount", ORDERS, "operand"), ("fee", ORDERS, "operand")},
        22: {("order_id", ORDERS, "operand")},
    }


# --------------------------------------------------------- case 44: CONCAT / || nullable arg


def test_c44_concat_and_pipes_reported_once_each() -> None:
    sql = """
        select
            first_name || ' ' || last_name as a,
            concat(first_name, ' ', last_name) as b
        from db.main.customers
    """
    findings = detect(sql, 44)
    assert len(findings) == 2
    for finding in findings:
        assert cols(finding) == {
            ("first_name", CUSTOMERS, "arg"),
            ("last_name", CUSTOMERS, "arg"),
        }
    notes = sorted(f.note for f in findings)
    assert notes == ["", "DuckDB/Snowflake difference"]


def test_c44_concat_ws_and_snowflake_dialect() -> None:
    sql = "select concat_ws(',', first_name, last_name) as a from db.main.customers"
    assert len(detect(sql, 44)) == 1
    assert len(detect(sql, 44, dialect="snowflake")) == 1


def test_c44_duckdb_semantics_skips_concat() -> None:
    sql = """
        select first_name || last_name as a, concat(first_name, last_name) as b
        from db.main.customers
    """
    findings = detect(sql, 44, semantics="duckdb")
    assert [f.snippet for f in findings] == ["customers.first_name || customers.last_name"]


@pytest.mark.parametrize(
    "expression",
    [
        "coalesce(first_name, '') || ' ' || coalesce(last_name, '')",
        "concat(coalesce(first_name, ''), iff(last_name is null, '', last_name))",
        "'a' || 'b'",
    ],
)
def test_c44_safe(expression: str) -> None:
    assert detect(f"select {expression} as x from db.main.customers", 44) == []


def test_c44_repeated_expression_in_ctes_reported_once() -> None:
    sql = """
        with a as (select first_name || last_name as n from db.main.customers),
             b as (select first_name || last_name as n from db.main.customers)
        select a.n from a cross join b
    """
    assert len(detect(sql, 44)) == 1


# -------------------------------------------------------------- case 58: PARTITION BY nullable


def test_c58_partition_by_nullable() -> None:
    sql = """
        select row_number() over (partition by customer_id, status order by order_date) as rn
        from db.main.orders
    """
    (finding,) = detect(sql, 58)
    assert cols(finding) == {
        ("customer_id", ORDERS, "partition"),
        ("status", ORDERS, "partition"),
    }


def test_c58_safe() -> None:
    sql = """
        select sum(amount) over (partition by coalesce(customer_id, -1)) as s,
               row_number() over (order by order_date) as rn
        from db.main.orders
    """
    assert detect(sql, 58) == []


# ----------------------------------------------------------------- relation through CTEs


def test_relation_follows_cte_and_union() -> None:
    sql = """
        with o as (select * from db.main.orders),
             u as (
                select customer_id from db.main.orders
                union all
                select customer_id from db.main.customers
             ),
             k as (select customer_id + 1 as customer_id from db.main.orders)
        select
            row_number() over (partition by o.customer_id) as a,
            row_number() over (partition by u.customer_id) as b,
            row_number() over (partition by k.customer_id) as c
        from o cross join u cross join k
    """
    relations = {next(iter(cols(f)))[1] for f in detect(sql, 58)}
    # pass-through CTE resolves to the table; UNION of two tables and a computed column
    # resolve to the model itself
    assert relations == {ORDERS, MODEL}
    assert len(detect(sql, 58)) == 3
