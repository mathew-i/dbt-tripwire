"""Phase 4: column lineage and upstream stop rules, on small inline projects."""

from typing import Any

import pytest
from sqlglot import exp, parse_one

from tripwire.artifacts import Node, RelationLookup
from tripwire.lineage import (
    Classification,
    Lineage,
    Origin,
    TraceMode,
    classify,
    grain_change,
    is_outer_join_ref,
)
from tripwire.parsing import NotAnalyzable, ParsedModel, make_schema, parse_node
from tripwire.sqlutil import DEFAULT_NULL_PRESERVING, leaf_scopes

DIALECT = "duckdb"

SOURCES: dict[str, dict[str, str]] = {
    "customers": {
        "id": "INTEGER",
        "national_id": "VARCHAR",
        "valid_from": "DATE",
        "name": "VARCHAR",
        "code": "VARCHAR",
    },
    "orders": {"order_id": "INTEGER", "customer_id": "INTEGER", "amount": "DECIMAL(10,2)"},
    "refunds": {"refund_id": "INTEGER", "order_id": "INTEGER", "amount": "DECIMAL(10,2)"},
}


def _uid(name: str) -> str:
    return f"source.p.raw.{name}" if name in SOURCES else f"model.p.{name}"


class Project:
    """Sources plus models given as SQL, parsed in order (each may read the ones before)."""

    def __init__(
        self,
        models: dict[str, str],
        *,
        python: tuple[str, ...] = (),
        null_preserving: frozenset[str] = DEFAULT_NULL_PRESERVING,
    ) -> None:
        schema: dict[str, Any] = {"db": {"main": {k: dict(v) for k, v in SOURCES.items()}}}
        self.relations = RelationLookup(DIALECT)
        self.nodes: dict[str, Node] = {}
        self.parsed: dict[str, ParsedModel] = {}
        not_analyzable: dict[str, str] = {}
        for table in SOURCES:
            self._add(Node(_uid(table), table, "source", f'"db"."main"."{table}"', None, None, ()))
        for name in python:
            self._add(Node(_uid(name), name, "model", f'"db"."main"."{name}"', "x", "python", ()))
            schema["db"]["main"][name] = {"id": "INTEGER"}
        for name, sql in models.items():
            deps = tuple(self.nodes)
            node = Node(_uid(name), name, "model", f'"db"."main"."{name}"', sql, "sql", deps)
            self._add(node)
            outcome = parse_node(node, make_schema(schema, DIALECT), DIALECT)
            if isinstance(outcome, NotAnalyzable):
                not_analyzable[node.unique_id] = outcome.reason
                continue
            self.parsed[node.unique_id] = outcome
            assert isinstance(outcome.tree, exp.Query)
            schema["db"]["main"][name] = dict.fromkeys(outcome.tree.named_selects, "VARCHAR")
        for name in python:
            not_analyzable[_uid(name)] = "python model"
        self.lineage = Lineage(
            self.nodes,
            self.relations,
            self.parsed,
            not_analyzable=not_analyzable,
            null_preserving=null_preserving,
            dialect=DIALECT,
        )

    def _add(self, node: Node) -> None:
        self.nodes[node.unique_id] = node
        self.relations.add(node)

    def model(self, name: str) -> ParsedModel:
        return self.parsed[_uid(name)]

    def column(self, model: str, name: str, *, table: str | None = None) -> exp.Column:
        """The first reference to column `name` (optionally of `table`) in `model`'s tree."""
        for column in self.model(model).tree.find_all(exp.Column):
            if column.name == name and (table is None or column.table == table):
                return column
        raise AssertionError(f"no column {name} in {model}")

    def trace(
        self,
        model: str,
        name: str,
        *,
        table: str | None = None,
        mode: TraceMode = "null",
        outer_join_stop: bool = True,
    ) -> tuple[Origin, ...]:
        column = self.column(model, name, table=table)
        return self.lineage.trace(
            self.model(model), column, mode=mode, outer_join_stop=outer_join_stop
        )

    def origins(self, model: str, name: str, **kwargs: Any) -> set[tuple[str, str, str]]:
        return {(o.node, o.column, o.kind) for o in self.trace(model, name, **kwargs)}

    def output(self, model: str, name: str, mode: TraceMode = "null") -> tuple[Origin, ...]:
        return self.lineage.trace_column(_uid(model), name, mode)


def _select_expr(sql: str) -> exp.Expr:
    tree = parse_one(f"select {sql} from t", read=DIALECT)
    assert isinstance(tree, exp.Select)
    return tree.selects[0]


# ------------------------------------------------------------------------------ classify


@pytest.mark.parametrize(
    "sql",
    [
        "id",
        "id as customer_id",
        "upper(id) as id",
        "lower(trim(id))",
        "ltrim(id)",
        "cast(id as varchar)",
        "id::varchar",
        "round(id, 2)",
        "abs(id)",
        "substr(id, 1, 3)",
        "(id)",
    ],
)
def test_classify_pass_through(sql: str) -> None:
    kind, column = classify(_select_expr(sql))
    assert kind is Classification.PASS_THROUGH
    assert column is not None and column.name == "id"


@pytest.mark.parametrize(
    "sql",
    [
        "md5(national_id || valid_from) as id",
        "coalesce(id, 0)",
        "case when id > 0 then id end",
        "try_cast(id as int)",
        "nullif(id, 0)",
        "sum(id)",
        "row_number() over (order by id)",
        "id + 1",
        "1",
    ],
)
def test_classify_computed(sql: str) -> None:
    assert classify(_select_expr(sql)) == (Classification.COMPUTED, None)


def test_classify_allowlist_is_configurable() -> None:
    expression = _select_expr("my_udf(id)")
    assert classify(expression)[0] is Classification.COMPUTED
    assert classify(expression, {"my_udf"})[0] is Classification.PASS_THROUGH
    assert classify(_select_expr("upper(id)"), {"my_udf"})[0] is Classification.COMPUTED


# ------------------------------------------------------------------------- in-model rules


def test_upper_continues_md5_stops_as_computed() -> None:
    p = Project(
        {
            "stg": "select upper(id) as id, md5(national_id || valid_from) as key from "
            '"db"."main"."customers"',
            "mart": 'select id, key from "db"."main"."stg"',
        }
    )
    (upper,) = p.trace("mart", "id")
    assert (upper.node, upper.column, upper.kind) == (_uid("customers"), "id", "source")
    assert upper.path == (_uid("mart"), _uid("stg"), _uid("customers"))
    (md5,) = p.trace("mart", "key")
    assert (md5.node, md5.column, md5.kind) == (_uid("stg"), "key", "computed")
    assert md5.path == (_uid("mart"), _uid("stg"))
    assert "MD5" in md5.detail.upper()


def test_renamed_column_is_followed_under_its_old_name() -> None:
    p = Project(
        {
            "stg": 'select id as customer_id from "db"."main"."customers"',
            "int": 'select customer_id as cust from "db"."main"."stg"',
            "mart": 'select cust from "db"."main"."int"',
        }
    )
    (origin,) = p.trace("mart", "cust")
    assert (origin.node, origin.column, origin.kind) == (_uid("customers"), "id", "source")
    assert origin.path == (_uid("mart"), _uid("int"), _uid("stg"), _uid("customers"))


def test_ctes_and_subqueries_are_walked_without_adding_path_entries() -> None:
    p = Project(
        {
            "mart": """
                with c as (select id as cid from "db"."main"."customers")
                select x.cid from (select cid from c) as x
            """
        }
    )
    (origin,) = p.trace("mart", "cid")
    assert (origin.column, origin.kind) == ("id", "source")
    assert origin.path == (_uid("mart"), _uid("customers"))


def test_right_side_of_left_join_stops_as_outer_join() -> None:
    p = Project(
        {
            "mart": """
                select o.order_id, c.name, o.amount
                from "db"."main"."orders" as o
                left join "db"."main"."customers" as c on o.customer_id = c.id
            """
        }
    )
    (name,) = p.trace("mart", "name")
    assert (name.node, name.column, name.kind, name.path) == (
        _uid("mart"),
        "name",
        "outer_join",
        (_uid("mart"),),
    )
    # The left side is not nullable.
    assert p.origins("mart", "amount") == {(_uid("orders"), "amount", "source")}
    # A column in the join's own ON is traced into the joined relation.
    assert p.origins("mart", "id", table="c") == {(_uid("customers"), "id", "source")}


def test_outer_join_stop_can_be_switched_off() -> None:
    p = Project(
        {
            "mart": """
                select o.order_id
                from "db"."main"."orders" as o
                left join "db"."main"."customers" as c on o.customer_id = c.id
                where c.name = 'x'
            """
        }
    )
    assert p.origins("mart", "name") == {(_uid("mart"), "name", "outer_join")}
    assert p.origins("mart", "name", outer_join_stop=False) == {
        (_uid("customers"), "name", "source")
    }


def test_full_and_right_join_sides() -> None:
    sql = """
        select o.amount, c.name, r.refund_id
        from "db"."main"."orders" as o
        right join "db"."main"."customers" as c on o.customer_id = c.id
        full join "db"."main"."refunds" as r on o.order_id = r.order_id
    """
    tree = parse_one(sql, read=DIALECT)
    assert isinstance(tree, exp.Select)
    refs = {c.sql(): c for c in tree.find_all(exp.Column)}
    assert is_outer_join_ref(refs["o.amount"], tree)  # RIGHT JOIN: the left side is nullable
    assert is_outer_join_ref(refs["c.name"], tree)  # FULL JOIN: both sides
    assert is_outer_join_ref(refs["r.refund_id"], tree)
    # o.order_id in the FULL JOIN's ON: o became nullable at the earlier RIGHT JOIN.
    on_order = next(c for c in tree.find_all(exp.Column) if c.sql() == "o.order_id")
    assert is_outer_join_ref(on_order, tree)
    on_customer = next(c for c in tree.find_all(exp.Column) if c.sql() == "c.id")
    assert not is_outer_join_ref(on_customer, tree)


def test_union_all_produces_two_paths() -> None:
    p = Project(
        {
            "stg_refunds": 'select order_id from "db"."main"."refunds" where order_id is not null',
            "events": """
                select order_id from "db"."main"."orders"
                union all
                select order_id from "db"."main"."stg_refunds"
            """,
            "mart": 'select order_id from "db"."main"."events"',
        }
    )
    origins = p.trace("mart", "order_id")
    assert {(o.node, o.kind, o.path) for o in origins} == {
        (_uid("orders"), "source", (_uid("mart"), _uid("events"), _uid("orders"))),
        (
            _uid("stg_refunds"),
            "guarded_by_filter",
            (_uid("mart"), _uid("events"), _uid("stg_refunds")),
        ),
    }


def test_is_not_null_filter_guards_only_its_column() -> None:
    p = Project(
        {
            "stg": """
                select upper(code) as code, name
                from "db"."main"."customers"
                where upper(code) is not null and name <> 'x'
            """,
            "mart": 'select code, name from "db"."main"."stg"',
        }
    )
    assert p.origins("mart", "code") == {(_uid("stg"), "code", "guarded_by_filter")}
    assert p.origins("mart", "name") == {(_uid("customers"), "name", "source")}


def test_python_model_and_unknown_relation_stop() -> None:
    p = Project(
        {"mart": 'select py.id, x.a from "db"."main"."py_model" as py, "db"."main"."unknown" as x'},
        python=("py_model",),
    )
    (python,) = p.trace("mart", "id")
    assert (python.node, python.kind, python.detail) == (
        _uid("py_model"),
        "not_analyzable",
        "python model",
    )
    assert python.path == (_uid("mart"), _uid("py_model"))
    (unknown,) = p.trace("mart", "a")
    assert (unknown.node, unknown.column, unknown.kind) == (_uid("mart"), "a", "unresolved")
    assert "not in manifest" in unknown.detail


def test_configured_allowlist_continues_through_udf() -> None:
    models = {
        "stg": 'select my_udf(name) as name from "db"."main"."customers"',
        "mart": 'select name from "db"."main"."stg"',
    }
    assert Project(models).origins("mart", "name") == {(_uid("stg"), "name", "computed")}
    extended = DEFAULT_NULL_PRESERVING | {"my_udf"}
    assert Project(models, null_preserving=extended).origins("mart", "name") == {
        (_uid("customers"), "name", "source")
    }


# ------------------------------------------------------------------------ case 2: grain


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        ('select id from "db"."main"."customers"', None),
        ('select id from "db"."main"."customers" where id > 1', None),
        ('select id, row_number() over (order by id) as rn from "db"."main"."customers"', None),
        ('select distinct id from "db"."main"."customers"', "distinct"),
        ('select id from "db"."main"."customers" group by id', "group by"),
        (
            'select id from "db"."main"."customers" '
            "qualify row_number() over (partition by id order by id) = 1",
            "qualify",
        ),
        (
            'select c.id from "db"."main"."customers" as c '
            'join "db"."main"."orders" as o on c.id = o.customer_id',
            "join",
        ),
        ('select id from "db"."main"."customers" union all select 1', "union"),
        ("select unnest([1, 2]) as id", "unnest"),
    ],
)
def test_grain_change(sql: str, reason: str | None) -> None:
    p = Project({"m": sql})
    root = p.lineage._model_scopes(p.model("m"))
    assert root is not None
    scopes = [root.root, *leaf_scopes(root.root)]
    assert next((r for s in scopes if (r := grain_change(s))), None) == reason


def test_grain_mode_stops_at_grain_change_and_computed_keys() -> None:
    p = Project(
        {
            "stg": 'select id, upper(code) as code from "db"."main"."customers"',
            "dedup": 'select distinct id from "db"."main"."stg"',
            "mart": """
                select o.order_id
                from "db"."main"."orders" as o
                join "db"."main"."stg" as s on o.customer_id = s.id
                join "db"."main"."dedup" as d on o.customer_id = d.id
                join "db"."main"."stg" as s2 on o.customer_id = s2.code
            """,
        }
    )
    assert p.origins("mart", "id", table="s", mode="grain") == {(_uid("customers"), "id", "source")}
    (dedup,) = p.trace("mart", "id", table="d", mode="grain")
    assert (dedup.node, dedup.kind, dedup.detail) == (_uid("dedup"), "grain_change", "distinct")
    # UPPER can merge two keys: not a pass-through for case 2.
    assert p.origins("mart", "code", table="s2", mode="grain") == {
        (_uid("stg"), "code", "computed")
    }
    # In NULL mode the same key continues through UPPER.
    assert p.origins("mart", "code", table="s2") == {(_uid("customers"), "code", "source")}


def test_grain_mode_ignores_not_null_filters() -> None:
    p = Project(
        {
            "stg": 'select id from "db"."main"."customers" where id is not null',
            "mart": 'select id from "db"."main"."stg"',
        }
    )
    assert p.origins("mart", "id") == {(_uid("stg"), "id", "guarded_by_filter")}
    assert p.origins("mart", "id", mode="grain") == {(_uid("customers"), "id", "source")}


# -------------------------------------------------------------------------- memo, cycles


def test_upstream_steps_are_memoized() -> None:
    p = Project(
        {
            "stg": 'select id, name from "db"."main"."customers"',
            "a": 'select id from "db"."main"."stg"',
            "b": 'select id from "db"."main"."stg"',
        }
    )
    first = p.trace("a", "id")
    steps = p.lineage.stats["node_steps"]
    assert steps == 2  # stg.id, customers.id
    second = p.trace("b", "id")
    assert p.lineage.stats["node_steps"] == steps + 0
    assert p.lineage.stats["cache_hits"] == 1
    assert [o.node for o in first] == [o.node for o in second]
    # Memo is per mode.
    p.trace("b", "id", mode="grain")
    assert p.lineage.stats["node_steps"] == steps + 2


def test_cycle_is_unresolved_not_infinite() -> None:
    p = Project({"a": 'select id from "db"."main"."customers"'})
    a = p.nodes[_uid("a")]
    # Point the customers relation at model a: a reads itself.
    p.relations = RelationLookup(DIALECT)
    p.relations.add(Node(a.unique_id, "a", "model", '"db"."main"."customers"', None, "sql", ()))
    p.lineage.relations = p.relations
    origins = p.output("a", "id")
    assert {(o.kind, o.detail) for o in origins} == {("unresolved", "cycle")}
