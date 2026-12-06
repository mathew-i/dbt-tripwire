"""Phase 3: join cardinality (which side of a join is the "one" side), profile first."""

import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import duckdb
import pytest
import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import build_scope

from tripwire.artifacts import Node, RelationLookup
from tripwire.cardinality import Cardinality, JoinCardinality
from tripwire.config import TripwireConfig
from tripwire.parsing import ParsedModel, make_schema, parse_node
from tripwire.profile import (
    DbtShowBackend,
    DuckDBBackend,
    Profiler,
    ProfileTarget,
    ProfileUnavailable,
    build_profile_query,
    duckdb_path_from_profile,
    open_backend,
)
from tripwire.rules.c02_fanout import note_for
from tripwire.tests_index import ConstraintRecord, TestIndex, TestRecord

SCHEMA: dict[str, Any] = {
    "db": {
        "main": {
            # sources
            "orders": {
                "order_id": "INTEGER",
                "customer_id": "INTEGER",
                "order_date": "DATE",
                "amount": "DECIMAL(18,2)",
            },
            "customers": {"customer_id": "INTEGER", "name": "VARCHAR"},
            "payments": {"payment_id": "INTEGER", "order_id": "INTEGER", "amount": "DECIMAL"},
            # models; their SQL is given per test
            "stg_orders": {"order_id": "INTEGER", "customer_id": "INTEGER", "order_date": "DATE"},
            "dim_customers": {"customer_id": "INTEGER", "n": "BIGINT"},
        }
    }
}
SOURCES = ("orders", "customers", "payments")


def uid(name: str) -> str:
    return f"source.p.raw.{name}" if name in SOURCES else f"model.p.{name}"


class SpyBackend(DuckDBBackend):
    """DuckDB backend that records the SQL it runs."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.sql: list[str] = []

    def fetch(self, sql: str) -> list[tuple[Any, ...]]:
        self.sql.append(sql)
        return super().fetch(sql)


def make_db(path: Path, data: Mapping[str, str]) -> Path:
    """A DuckDB file `db.duckdb` with every SCHEMA table; `data` fills some of them.

    `data` maps a table name to a SELECT that gives its rows in SCHEMA column order.
    """
    db = path / "db.duckdb"
    con = duckdb.connect(str(db))
    try:
        for name, columns in SCHEMA["db"]["main"].items():
            cols = ", ".join(f"{c} {t}" for c, t in columns.items())
            con.execute(f"create table main.{name} ({cols})")
            if name in data:
                con.execute(f"insert into main.{name} {data[name]}")
    finally:
        con.close()
    return db


@pytest.fixture
def profile_db(tmp_path: Path) -> Iterator[Any]:
    """Factory: `profile_db({table: select})` returns a Profiler over a fresh DuckDB file."""
    opened: list[Profiler] = []

    def factory(data: Mapping[str, str]) -> Profiler:
        profiler = Profiler(SpyBackend(make_db(tmp_path, data)), "duckdb")
        opened.append(profiler)
        return profiler

    yield factory
    for profiler in opened:
        profiler.close()


def keys_with_dups(distinct: int, duplicated: int) -> str:
    """customer_id 1..distinct once, and 1..duplicated a second time."""
    return (
        f"select range + 1, 'n' from range({distinct})"
        f" union all select range + 1, 'dup' from range({duplicated})"
    )


def join_side(
    sql: str,
    models: Mapping[str, str] | None = None,
    *,
    unique: Sequence[tuple[str, Sequence[str]]] = (),
    constraints: Sequence[tuple[str, str, Sequence[str]]] = (),
    profiler: Profiler | None = None,
    config: TripwireConfig | None = None,
    tests: Sequence[TestRecord] = (),
) -> JoinCardinality | None:
    """Cardinality of the first join in `sql` (a model named `m`)."""
    cardinality, model = make_cardinality(
        sql,
        models,
        unique=unique,
        constraints=constraints,
        profiler=profiler,
        config=config,
        tests=tests,
    )
    join = model.tree.find(exp.Join)
    assert join is not None
    root = build_scope(model.tree)
    assert root is not None
    scope = next(s for s in root.traverse() if s.expression is join.parent)
    return cardinality.one_side(join, scope, model.node)


def make_cardinality(
    sql: str,
    models: Mapping[str, str] | None = None,
    *,
    unique: Sequence[tuple[str, Sequence[str]]] = (),
    constraints: Sequence[tuple[str, str, Sequence[str]]] = (),
    profiler: Profiler | None = None,
    config: TripwireConfig | None = None,
    tests: Sequence[TestRecord] = (),
) -> tuple[Cardinality, ParsedModel]:
    """A Cardinality over SOURCES and `models`, and the parsed model `m` (its SQL is `sql`)."""
    models = {**(models or {}), "m": sql}
    nodes: dict[str, Node] = {}
    for name in SOURCES:
        nodes[uid(name)] = Node(
            uid(name),
            name,
            "source",
            f'"db"."main"."{name}"',
            None,
            None,
            (),
        )
    for name, code in models.items():
        nodes[uid(name)] = Node(
            uid(name),
            name,
            "model",
            f'"db"."main"."{name}"',
            code,
            "sql",
            (),
        )
    relations = RelationLookup("duckdb")
    for node in nodes.values():
        relations.add(node)
    mapping = make_schema(SCHEMA, "duckdb")
    parsed: dict[str, ParsedModel] = {}
    for name in models:
        result = parse_node(nodes[uid(name)], mapping, "duckdb")
        assert isinstance(result, ParsedModel), result
        parsed[uid(name)] = result

    records = list(tests)
    for i, (name, columns) in enumerate(unique):
        if len(columns) == 1:
            records.append(TestRecord(f"test.{i}", "unique", None, uid(name), columns[0]))
        else:
            records.append(
                TestRecord(
                    f"test.{i}",
                    "unique_combination_of_columns",
                    "dbt_utils",
                    uid(name),
                    None,
                    {"combination_of_columns": list(columns)},
                )
            )
    index = TestIndex(
        records,
        [ConstraintRecord(uid(n), t, tuple(c)) for n, t, c in constraints],
        "duckdb",
    )
    cardinality = Cardinality(
        nodes, relations, parsed, "duckdb", tests=index, config=config, profiler=profiler
    )
    return cardinality, parsed[uid("m")]


ORDERS_PAYMENTS = """
    select o.order_id from db.main.orders o
    left join db.main.payments p on o.order_id = p.order_id
"""
ORDERS_CUSTOMERS = """
    select o.order_id from db.main.orders o
    join db.main.customers c on o.customer_id = c.customer_id
"""


def kinds(result: JoinCardinality | None) -> tuple[str, str | None, str | None]:
    assert result is not None
    return (
        result.side,
        result.left.evidence.kind if result.left.evidence else None,
        result.right.evidence.kind if result.right.evidence else None,
    )


# ------------------------------------------------------------------ no evidence


def test_no_evidence_is_none() -> None:
    assert kinds(join_side(ORDERS_PAYMENTS)) == ("none", None, None)


def test_join_without_equality_has_no_cardinality() -> None:
    sql = "select 1 from db.main.orders o join db.main.payments p on o.amount > p.amount"
    assert join_side(sql) is None


# --------------------------------------------- fallback 1: tests (no profile)


def test_unique_test() -> None:
    result = join_side(ORDERS_PAYMENTS, unique=[("orders", ["order_id"])])
    assert kinds(result) == ("left", "fallback_tested", None)
    assert result is not None and result.left.evidence is not None
    assert result.left.evidence.detail == "unique"
    assert not result.left.profiled


def test_unique_combination_of_columns() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.payments p on o.order_id = p.order_id and o.amount = p.amount
    """
    result = join_side(sql, unique=[("payments", ["order_id", "amount"])])
    assert kinds(result) == ("right", None, "fallback_tested")


@pytest.mark.parametrize("kind", ["primary_key", "unique"])
def test_constraint(kind: str) -> None:
    result = join_side(ORDERS_CUSTOMERS, constraints=[("customers", kind, ["customer_id"])])
    assert kinds(result) == ("right", None, "fallback_tested")


def test_unique_on_subset_of_join_key() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.stg_orders s on o.order_id = s.order_id and o.order_date = s.order_date
    """
    models = {"stg_orders": "select order_id, customer_id, order_date from db.main.orders"}
    result = join_side(sql, models, unique=[("stg_orders", ["order_id"])])
    assert kinds(result) == ("right", None, "fallback_tested")
    assert result is not None and result.right.evidence is not None
    assert result.right.evidence.columns == ("order_id",)


def test_unique_on_superset_of_join_key_is_not_one() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.payments p on o.order_id = p.order_id
    """
    result = join_side(sql, unique=[("payments", ["order_id", "payment_id"])])
    assert kinds(result) == ("none", None, None)


def test_filtered_test_does_not_count() -> None:
    test = TestRecord("t", "unique", None, uid("customers"), "customer_id", where="name > 'a'")
    assert kinds(join_side(ORDERS_CUSTOMERS, tests=[test])) == ("none", None, None)


def test_custom_uniqueness_test_from_config() -> None:
    test = TestRecord("t", "is_pk", "my_pkg", uid("customers"), "customer_id")
    config = TripwireConfig(uniqueness_tests={"my_pkg.is_pk": "column_name"})
    assert kinds(join_side(ORDERS_CUSTOMERS, tests=[test])) == ("none", None, None)
    assert kinds(join_side(ORDERS_CUSTOMERS, tests=[test], config=config)) == (
        "right",
        None,
        "fallback_tested",
    )


def test_both_sides_one() -> None:
    result = join_side(
        ORDERS_CUSTOMERS,
        unique=[("customers", ["customer_id"]), ("orders", ["customer_id"])],
    )
    assert kinds(result) == ("both", "fallback_tested", "fallback_tested")


def test_expression_key_is_not_one() -> None:
    sql = """
        select o.order_id from db.main.orders o
        join db.main.customers c on o.customer_id = abs(c.customer_id)
    """
    result = join_side(sql, unique=[("customers", ["customer_id"])])
    assert kinds(result) == ("none", None, None)


# ----------------------------------------- fallback 2: SQL shape (no profile)

DIM = "dim_customers"
DIM_JOIN = """
    select o.order_id from db.main.orders o
    join db.main.dim_customers d on o.customer_id = d.customer_id
"""


@pytest.mark.parametrize(
    "dim_sql",
    [
        "select customer_id, count(*) as n from db.main.orders group by customer_id",
        "select distinct customer_id, 1 as n from db.main.orders where customer_id is not null",
        """
        select customer_id, amount as n from db.main.orders
        qualify row_number() over (partition by customer_id order by order_date desc) = 1
        """,
        """
        with ranked as (
            select customer_id, amount,
                   row_number() over (partition by customer_id order by order_date) as rn
            from db.main.orders
        )
        select customer_id, amount as n from ranked where rn = 1
        """,
    ],
    ids=["group_by", "distinct", "qualify", "where_rn"],
)
def test_sql_shape_of_upstream_model(dim_sql: str) -> None:
    result = join_side(DIM_JOIN, {DIM: dim_sql})
    assert kinds(result) == ("right", None, "fallback_sql_shape")


def test_distinct_on_more_columns_than_the_key_is_not_one() -> None:
    dim_sql = "select distinct customer_id, amount as n from db.main.orders"
    assert kinds(join_side(DIM_JOIN, {DIM: dim_sql})) == ("none", None, None)


def test_group_by_on_unprojected_column_is_not_one() -> None:
    dim_sql = "select customer_id, count(*) as n from db.main.orders group by customer_id, amount"
    assert kinds(join_side(DIM_JOIN, {DIM: dim_sql})) == ("none", None, None)


def test_sql_shape_of_cte_in_the_same_model() -> None:
    sql = """
        with per_customer as (
            select customer_id, sum(amount) as total from db.main.orders group by customer_id
        )
        select c.name from db.main.customers c
        join per_customer p on c.customer_id = p.customer_id
    """
    result = join_side(sql)
    assert kinds(result) == ("right", None, "fallback_sql_shape")
    assert result is not None and result.right.evidence is not None
    assert result.right.evidence.detail == "group by"


def test_pass_through_continues_upstream() -> None:
    # stg_orders renames nothing and filters; the unique test on the source still holds.
    models = {
        "stg_orders": "select order_id, customer_id, order_date from db.main.orders"
        " where order_date is not null"
    }
    sql = """
        with s as (select * from db.main.stg_orders)
        select p.payment_id from db.main.payments p
        join s on p.order_id = s.order_id
    """
    result = join_side(sql, models, unique=[("orders", ["order_id"])])
    assert kinds(result) == ("right", None, "fallback_tested")
    assert result is not None and result.right.evidence is not None
    assert result.right.evidence.node == uid("orders")


def test_rename_is_followed_upstream() -> None:
    models = {
        "dim_customers": "select order_id as customer_id, 1 as n from db.main.orders",
    }
    result = join_side(DIM_JOIN, models, unique=[("orders", ["order_id"])])
    assert kinds(result) == ("right", None, "fallback_tested")


def test_join_in_upstream_model_stops_pass_through() -> None:
    models = {
        "dim_customers": """
            select o.order_id as customer_id, p.payment_id as n
            from db.main.orders o join db.main.payments p on o.order_id = p.order_id
        """,
    }
    result = join_side(DIM_JOIN, models, unique=[("orders", ["order_id"])])
    assert kinds(result) == ("none", None, None)


# --------------------------------------------------------------- query builder


@pytest.mark.parametrize("dialect", ["duckdb", "snowflake"])
def test_profile_query_parses_in_both_dialects(dialect: str) -> None:
    target = ProfileTarget(exp.to_table("db.main.payments"), ("amount", "order_id"))
    sql = build_profile_query([target]).sql(dialect=dialect)
    sqlglot.parse_one(sql, read=dialect)
    assert "==" not in sql
    assert "COUNT_IF(_tw_cnt = 1)" in sql
    assert "COUNT_IF(_tw_cnt > 1)" in sql


def test_profile_query_groups_a_composite_key_by_all_its_columns() -> None:
    target = ProfileTarget(exp.to_table("db.main.payments"), ("amount", "order_id"))
    query = build_profile_query([target])
    grouped = query.args["with_"].expressions[0].this
    assert [c.name for c in grouped.args["group"].expressions] == ["amount", "order_id"]
    nulls = [n.this.name for n in grouped.args["where"].find_all(exp.Is)]
    assert sorted(nulls) == ["amount", "order_id"]


def test_profile_query_batches_targets_with_union_all() -> None:
    targets = [
        ProfileTarget(exp.to_table("db.main.orders"), ("order_id",)),
        ProfileTarget(exp.to_table("db.main.payments"), ("order_id",)),
    ]
    query = build_profile_query(targets)
    assert isinstance(query, exp.Union) and not query.args.get("distinct")


# ------------------------------------------------------------------ profile decides


@pytest.mark.parametrize(
    ("distinct", "duplicated", "side"),
    [
        (200, 1, "right"),  # 0.5%
        (100, 1, "right"),  # exactly 1%
        (200, 2, "right"),  # exactly 1%
        (200, 3, "none"),  # 1.5%
    ],
    ids=["0.5%", "1%", "1%-of-200", "1.5%"],
)
def test_profile_threshold(profile_db: Any, distinct: int, duplicated: int, side: str) -> None:
    profiler = profile_db({"customers": keys_with_dups(distinct, duplicated)})
    result = join_side(ORDERS_CUSTOMERS, profiler=profiler)
    assert result is not None
    assert result.side == side
    assert result.right.dup_ratio == pytest.approx(duplicated / distinct)
    if side == "right":
        assert result.right.evidence is not None and result.right.evidence.kind == "profile"


def test_profile_threshold_from_config(profile_db: Any) -> None:
    profiler = profile_db({"customers": keys_with_dups(100, 5)})
    assert kinds(join_side(ORDERS_CUSTOMERS, profiler=profiler)) == ("none", None, None)
    config = TripwireConfig(almost_unique_max_dup_ratio=0.1)
    result = join_side(ORDERS_CUSTOMERS, profiler=profiler, config=config)
    assert kinds(result) == ("right", None, "profile")


def test_default_threshold_is_one_percent() -> None:
    assert TripwireConfig().almost_unique_max_dup_ratio == 0.01


def test_null_keys_are_neither_duplicates_nor_uniques(profile_db: Any) -> None:
    rows = "select range + 1, 'n' from range(10) union all select null, 'x' from range(50)"
    profiler = profile_db({"customers": rows})
    target = ProfileTarget(exp.to_table("db.main.customers"), ("customer_id",))
    counts = profiler.counts(target)
    assert counts is not None
    assert (counts.duplicates, counts.uniques) == (0, 10)
    assert kinds(join_side(ORDERS_CUSTOMERS, profiler=profiler)) == ("right", None, "profile")


def test_only_null_keys_is_no_data(profile_db: Any) -> None:
    profiler = profile_db({"customers": "select null, 'x' from range(5)"})
    result = join_side(ORDERS_CUSTOMERS, profiler=profiler)
    assert result is not None and result.right.dup_ratio is None


def test_composite_key_is_profiled_on_all_its_columns(profile_db: Any) -> None:
    # order_id repeats, (order_id, amount) does not.
    rows = "select range, range % 10, range from range(100)"
    profiler = profile_db({"payments": rows})
    sql = """
        select o.order_id from db.main.orders o
        join db.main.payments p on o.order_id = p.order_id and o.amount = p.amount
    """
    assert kinds(join_side(sql, profiler=profiler)) == ("right", None, "profile")
    one_column = "select o.order_id from db.main.orders o join db.main.payments p"
    one_column += " on o.order_id = p.order_id"
    assert kinds(join_side(one_column, profiler=profiler)) == ("none", None, None)


def test_profile_contradicting_a_unique_test_wins_and_is_noted(profile_db: Any) -> None:
    profiler = profile_db(
        {"customers": keys_with_dups(100, 50), "orders": "select range, 1, null, 1 from range(5)"}
    )
    result = join_side(ORDERS_CUSTOMERS, unique=[("customers", ["customer_id"])], profiler=profiler)
    assert result is not None
    assert result.side == "none"
    assert result.right.dup_ratio == pytest.approx(0.5)
    assert result.right.contradicted is not None
    assert result.right.contradicted.kind == "fallback_tested"
    assert "contradicted by data" in note_for(result)


def test_contradiction_is_noted_in_the_finding(profile_db: Any) -> None:
    # orders.order_id is "one" by the data; payments has a unique test the data contradicts.
    profiler = profile_db(
        {
            "orders": "select range, 1, null, 1 from range(10)",
            "payments": "select range, range % 5, 1 from range(10)",
        }
    )
    result = join_side(ORDERS_PAYMENTS, unique=[("payments", ["order_id"])], profiler=profiler)
    assert kinds(result) == ("left", "profile", None)
    assert result is not None
    note = note_for(result)
    assert "left profile: dup_ratio 0.00% on orders(order_id)" in note
    assert "fallback_tested: unique on payments(order_id) contradicted by data" in note


def test_empty_relation_falls_back_to_tests(profile_db: Any) -> None:
    profiler = profile_db({})
    result = join_side(ORDERS_CUSTOMERS, unique=[("customers", ["customer_id"])], profiler=profiler)
    assert kinds(result) == ("right", None, "fallback_tested")
    assert result is not None and not result.right.profiled
    assert "not profiled" in note_for(result)


def test_empty_relation_falls_back_to_sql_shape(profile_db: Any) -> None:
    profiler = profile_db({})
    dim_sql = "select customer_id, count(*) as n from db.main.orders group by customer_id"
    result = join_side(DIM_JOIN, {DIM: dim_sql}, profiler=profiler)
    assert kinds(result) == ("right", None, "fallback_sql_shape")
    assert result is not None and not result.right.profiled
    assert "not profiled" in note_for(result)


def test_missing_relation_falls_back(profile_db: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    profiler = profile_db({})  # created before `not_built` is added to SCHEMA
    monkeypatch.setitem(SCHEMA["db"]["main"], "not_built", {"order_id": "INTEGER"})
    sql = """
        select o.order_id from db.main.orders o
        join db.main.not_built x on o.order_id = x.order_id
    """
    result = join_side(sql, unique=[("orders", ["order_id"])], profiler=profiler)
    assert kinds(result) == ("left", "fallback_tested", None)
    assert result is not None and result.right.dup_ratio is None


def test_cte_input_is_profiled_through_the_model_with_clause(profile_db: Any) -> None:
    # customers repeats ids only on rows named 'dup'; the CTE filters them out.
    profiler = profile_db({"customers": keys_with_dups(100, 50)})
    sql = """
        with clean as (select customer_id, name from db.main.customers where name <> 'dup')
        select o.order_id from db.main.orders o
        join clean c on o.customer_id = c.customer_id
    """
    result = join_side(sql, profiler=profiler)
    assert kinds(result) == ("right", None, "profile")
    assert result is not None and result.right.evidence is not None
    assert result.right.evidence.relation == "m.clean"
    backend = profiler.backend
    assert isinstance(backend, SpyBackend)
    assert any(q.startswith('WITH "clean" AS (') and 'FROM "clean"' in q for q in backend.sql)


def test_subquery_input_is_profiled(profile_db: Any) -> None:
    profiler = profile_db({"customers": keys_with_dups(100, 50)})
    sql = """
        select o.order_id from db.main.orders o
        join (select distinct customer_id from db.main.customers) c
          on o.customer_id = c.customer_id
    """
    assert kinds(join_side(sql, profiler=profiler)) == ("right", None, "profile")


def test_one_query_per_model_and_cache_per_relation(profile_db: Any) -> None:
    profiler = profile_db({"customers": keys_with_dups(100, 0)})
    sql = """
        with c2 as (select * from db.main.customers)
        select o.order_id from db.main.orders o
        join db.main.customers c on o.customer_id = c.customer_id
        join db.main.payments p on o.order_id = p.order_id
        join c2 on c2.customer_id = c.customer_id
    """
    cardinality, model = make_cardinality(sql, profiler=profiler)
    root = build_scope(model.tree)
    assert root is not None
    joins = [
        (j, next(s for s in root.traverse() if s.expression is j.parent))
        for j in model.tree.find_all(exp.Join)
    ]
    cardinality.prefetch(joins, model.node)
    assert profiler.queries == 1
    for join, scope in joins:
        cardinality.one_side(join, scope, model.node)
    assert profiler.queries == 1  # every side was in the batch
    cardinality.prefetch(joins, model.node)
    assert profiler.queries == 1  # cached for the whole scan


def test_failing_batch_retries_each_target(profile_db: Any) -> None:
    profiler = profile_db({"customers": keys_with_dups(100, 0)})
    targets = [
        ProfileTarget(exp.to_table("db.main.customers"), ("customer_id",)),
        ProfileTarget(exp.to_table("db.main.nope"), ("customer_id",)),
    ]
    profiler.prefetch(targets, [])
    assert profiler.queries == 3
    counts = profiler.counts(targets[0])
    assert counts is not None and counts.uniques == 100
    assert profiler.counts(targets[1]) is None
    assert profiler.queries == 3


# ------------------------------------------------------------------- backends


def test_duckdb_backend_is_read_only(tmp_path: Path) -> None:
    db = make_db(tmp_path, {})
    backend = DuckDBBackend(db)
    try:
        with pytest.raises(Exception, match="read-only"):
            backend.fetch("create table x (i integer)")
    finally:
        backend.close()


def test_duckdb_backend_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ProfileUnavailable):
        DuckDBBackend(tmp_path / "nope.duckdb")


def test_duckdb_path_from_dbt_profile(fixture_dir: Path) -> None:
    assert duckdb_path_from_profile(fixture_dir) == fixture_dir / "fixture.duckdb"


def test_duckdb_path_renders_env_var(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "dbt_project.yml").write_text("name: p\nprofile: p\n")
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "profiles.yml").write_text(
        "p:\n  target: dev\n  outputs:\n"
        "    dev: {type: duckdb, path: \"{{ env_var('TW_DB', 'dev.duckdb') }}\"}\n"
        "    ci: {type: duckdb, path: /abs/ci.duckdb}\n"
        "    sf: {type: snowflake, account: x}\n"
    )
    monkeypatch.setenv("DBT_PROFILES_DIR", str(profiles))
    assert duckdb_path_from_profile(tmp_path) == tmp_path / "dev.duckdb"
    monkeypatch.setenv("TW_DB", "other.duckdb")
    assert duckdb_path_from_profile(tmp_path) == tmp_path / "other.duckdb"
    assert duckdb_path_from_profile(tmp_path, target="ci") == Path("/abs/ci.duckdb")
    with pytest.raises(ProfileUnavailable, match="not duckdb"):
        duckdb_path_from_profile(tmp_path, target="sf")
    with pytest.raises(ProfileUnavailable, match="not found"):
        duckdb_path_from_profile(tmp_path, target="nope")


def test_open_backend_uses_dbt_show_for_other_adapters(tmp_path: Path) -> None:
    assert isinstance(open_backend("snowflake", tmp_path), DbtShowBackend)


DBT_SHOW_CHECK = """
import sys
from pathlib import Path
from sqlglot import exp
from tripwire.profile import DbtShowBackend, Profiler, ProfileTarget

project = Path(sys.argv[1])
target_dir = project / "target"
before = (target_dir / "manifest.json").stat().st_mtime_ns
profiler = Profiler(DbtShowBackend(project, project), "duckdb")
targets = [
    ProfileTarget(exp.to_table('"fixture"."main"."stg_orders"'), ("order_id",)),
    ProfileTarget(exp.to_table('"fixture"."main"."stg_payments"'), ("order_id",)),
]
profiler.prefetch(targets, [])
orders, payments = (profiler.counts(t) for t in targets)
profiler.close()
assert profiler.queries == 1, profiler.queries
assert orders is not None and orders.dup_ratio == 0, orders
assert payments is not None and payments.dup_ratio == 0.25, payments
assert (target_dir / "manifest.json").stat().st_mtime_ns == before, "target/ was rewritten"
print("ok")
"""


def test_dbt_show_backend_on_fixture(target_dir: Path, fixture_dir: Path) -> None:
    # In a subprocess: dbt-duckdb keeps the file open read-write for the rest of the process,
    # which would block the read-only profile in later tests.
    result = subprocess.run(
        [sys.executable, "-c", DBT_SHOW_CHECK, str(fixture_dir)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().endswith("ok")
