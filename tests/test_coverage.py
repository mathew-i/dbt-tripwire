"""Phase 6: coverage statuses from the test inventory, on small inline projects."""

from typing import Any

import pytest

from tests.test_lineage import Project, _uid
from tripwire.config import TripwireConfig
from tripwire.coverage import Coverage, combine
from tripwire.exceptions import ExceptionEntry, ExceptionSet, LoadedException, Matcher
from tripwire.exceptions import apply_exceptions as apply_exc
from tripwire.lineage import Origin
from tripwire.parsing import make_schema
from tripwire.rules import ALL_RULES, Finding, FindingColumn, detect_model
from tripwire.tests_index import ConstraintRecord, TestIndex, TestRecord

STG = 'select order_id, customer_id, round(amount, 2) as order_amount from "db"."main"."orders"'
INT = 'select order_id, customer_id, order_amount from "db"."main"."stg"'
MART = 'select i.order_amount + 1 as total from "db"."main"."mid" as i'


def _test(name: str, model: str, column: str | None, n: int = 0, **kwargs: Any) -> TestRecord:
    namespace = kwargs.pop("namespace", None)
    return TestRecord(
        unique_id=f"test.p.{name}_{model}_{column}_{n}",
        name=name,
        namespace=namespace,
        node_id=_uid(model),
        column=column,
        kwargs=kwargs.pop("kwargs", {}),
        **kwargs,
    )


def _findings(
    project: Project,
    model: str,
    case: int,
    tests: list[TestRecord] = (),  # type: ignore[assignment]
    constraints: list[ConstraintRecord] = (),  # type: ignore[assignment]
    config: TripwireConfig | None = None,
) -> list[Finding]:
    rules = [r for r in ALL_RULES if r.case == case]
    findings = detect_model(
        project.model(model),
        project.relations,
        make_schema({}, "duckdb"),
        "duckdb",
        rules=rules,
        lineage=project.lineage,
    )
    return Coverage(TestIndex(tests, constraints, "duckdb"), config).apply(findings)


def _one(project: Project, model: str, case: int, *tests: TestRecord, **kw: Any) -> Finding:
    (finding,) = _findings(project, model, case, list(tests), **kw)
    return finding


@pytest.fixture(scope="module")
def chain() -> Project:
    """orders (source) -> stg -> mid -> mart, with `order_amount + 1` in mart (case 21)."""
    return Project({"stg": STG, "mid": INT, "mart": MART})


# ------------------------------------------------------------------------ null cases


def test_no_test_is_missing_and_the_origin_is_the_source(chain: Project) -> None:
    finding = _one(chain, "mart", 21)
    assert finding.coverage_status == finding.status == "missing"
    (column,) = finding.columns
    assert column.coverage is not None
    (path,) = column.coverage.paths
    assert path.path == (_uid("mart"), _uid("mid"), _uid("stg"), _uid("orders"))
    assert path.origin.kind == "source" and path.origin.column == "amount"


def test_test_at_the_source_under_its_source_name(chain: Project) -> None:
    finding = _one(chain, "mart", 21, _test("not_null", "orders", "amount"))
    assert finding.status == "covered"
    assert (finding.test_name, finding.test_node, finding.test_column) == (
        "not_null",
        _uid("orders"),
        "amount",
    )


def test_test_in_the_middle_stops_the_walk(chain: Project) -> None:
    finding = _one(
        chain,
        "mart",
        21,
        _test("not_null", "stg", "order_amount"),
        _test("not_null", "orders", "amount"),
    )
    assert finding.status == "covered"
    assert finding.test_node == _uid("stg")
    (column,) = finding.columns
    assert column.coverage is not None
    (path,) = column.coverage.paths
    # The path ends at the test: the source above it is not walked for coverage.
    assert path.path == (_uid("mart"), _uid("mid"), _uid("stg"))


def test_test_on_the_finding_model_or_downstream_does_not_count() -> None:
    project = Project(
        {
            "stg": STG,
            "mart": MART.replace('"mid"', '"stg"'),
            "after": 'select * from "db"."main"."mart"',
        }
    )
    finding = _one(
        project,
        "mart",
        21,
        _test("not_null", "mart", "total"),
        _test("not_null", "mart", "order_amount"),
        _test("not_null", "after", "order_amount"),
    )
    assert finding.status == "missing"


@pytest.mark.parametrize(
    ("config", "reason"),
    [
        ({"severity": "warn"}, "severity warn"),
        ({"where": "amount > 0"}, "where"),
        ({"enabled": False}, "disabled"),
    ],
)
def test_weak_test_only_is_weakly_covered(
    chain: Project, config: dict[str, Any], reason: str
) -> None:
    finding = _one(chain, "mart", 21, _test("not_null", "mid", "order_amount", **config))
    assert finding.status == "weakly_covered"
    (column,) = finding.columns
    assert column.coverage is not None
    (hit,) = column.coverage.tests()
    assert hit.weak_reason == reason
    # The walk went on past the weak test, to the origin.
    assert column.coverage.paths[0].path[-1] == _uid("orders")


def test_weak_test_below_a_full_one_is_covered(chain: Project) -> None:
    finding = _one(
        chain,
        "mart",
        21,
        _test("not_null", "mid", "order_amount", severity="warn"),
        _test("not_null", "orders", "amount"),
    )
    assert finding.status == "covered"
    (column,) = finding.columns
    assert column.coverage is not None
    assert [h.node for h in column.coverage.tests()] == [_uid("orders"), _uid("mid")]


@pytest.mark.parametrize("name", ["accepted_values", "unique", "relationships"])
def test_insufficient_tests_for_null_cases(chain: Project, name: str) -> None:
    assert _one(chain, "mart", 21, _test(name, "stg", "order_amount")).status == "missing"


def test_dbt_expectations_not_null_counts(chain: Project) -> None:
    test = _test(
        "expect_column_values_to_not_be_null", "stg", "order_amount", namespace="dbt_expectations"
    )
    assert _one(chain, "mart", 21, test).status == "covered"


@pytest.mark.parametrize(
    ("kind", "enforced", "status"),
    [
        ("not_null", True, "covered"),
        ("primary_key", True, "covered"),
        ("not_null", False, "weakly_covered"),
        ("unique", True, "missing"),
    ],
)
def test_constraints(chain: Project, kind: str, enforced: bool, status: str) -> None:
    constraint = ConstraintRecord(_uid("mid"), kind, ("order_amount",), enforced)
    (finding,) = _findings(chain, "mart", 21, constraints=[constraint])
    assert finding.status == status


def test_custom_generic_test_counts_once_configured(chain: Project) -> None:
    test = _test("is_present", "stg", "order_amount")
    assert _one(chain, "mart", 21, test).status == "missing"
    config = TripwireConfig(not_null_tests={"not_null": "column_name", "is_present": "column_name"})
    assert _one(chain, "mart", 21, test, config=config).status == "covered"


def test_several_columns_some_covered_is_partially_covered() -> None:
    project = Project({"mart": 'select o.amount + o.customer_id as x from "db"."main"."orders" o'})
    finding = _one(project, "mart", 21, _test("not_null", "orders", "amount"))
    assert finding.status == "partially_covered"
    assert {c.column: c.coverage.status for c in finding.columns if c.coverage} == {
        "amount": "covered",
        "customer_id": "missing",
    }


def test_union_needs_a_test_on_every_branch() -> None:
    project = Project(
        {
            "events": """select order_id from "db"."main"."orders"
                union all select order_id from "db"."main"."refunds" """,
            "mart": "select row_number() over (partition by order_id) as rn"
            ' from "db"."main"."events"',
        }
    )
    one = _test("not_null", "orders", "order_id")
    assert _one(project, "mart", 58, one).status == "missing"
    both = _test("not_null", "refunds", "order_id", 1)
    assert _one(project, "mart", 58, one, both).status == "covered"
    # A test on the union model covers both branches at once.
    assert _one(project, "mart", 58, _test("not_null", "events", "order_id")).status == "covered"


def test_is_not_null_filter_covers_the_column() -> None:
    project = Project(
        {
            "stg": 'select order_id, amount from "db"."main"."orders" where amount is not null',
            "mart": 'select amount + 1 as x from "db"."main"."stg"',
        }
    )
    finding = _one(project, "mart", 21)
    assert finding.status == "covered"
    assert finding.test_name == "IS NOT NULL filter"


# ---------------------------------------------------------------------------- case 5

CASE_5 = {
    "stg_orders": 'select order_id from "db"."main"."orders"',
    "stg_refunds": 'select order_id, amount from "db"."main"."refunds"',
    "mart": """select o.order_id from "db"."main"."stg_orders" o
        left join "db"."main"."stg_refunds" r on o.order_id = r.order_id
        where r.amount > 0""",
}


def _relationship(
    model: str = "stg_orders", to: str = "stg_refunds", field: str = "order_id", **kw: Any
) -> TestRecord:
    return _test(
        "relationships",
        model,
        "order_id",
        kwargs={"to": f"ref('{to}')", "field": field},
        depends_on=(_uid(model), _uid(to)),
        **kw,
    )


@pytest.fixture(scope="module")
def case_5() -> Project:
    return Project(CASE_5)


@pytest.mark.parametrize(
    ("tests", "status"),
    [
        ([], "missing"),
        (["rel"], "partially_covered"),
        (["nn"], "partially_covered"),
        (["rel", "nn"], "covered"),
        (["rel_warn", "nn"], "weakly_covered"),
        (["rel_wrong_field", "nn"], "partially_covered"),
        (["rel_wrong_direction", "nn"], "partially_covered"),
    ],
)
def test_case_5_needs_both_tests(case_5: Project, tests: list[str], status: str) -> None:
    available = {
        "rel": _relationship(),
        "rel_warn": _relationship(severity="warn"),
        "rel_wrong_field": _relationship(field="refund_id"),
        "rel_wrong_direction": _relationship("stg_refunds", "stg_orders"),
        "nn": _test("not_null", "stg_refunds", "amount"),
    }
    finding = _one(case_5, "mart", 5, *(available[t] for t in tests))
    assert finding.status == status


def test_case_5_relationship_to_the_source_of_the_right_key(case_5: Project) -> None:
    rel = _relationship(to="refunds")
    nn = _test("not_null", "refunds", "amount")
    assert _one(case_5, "mart", 5, rel, nn).status == "covered"


# ---------------------------------------------------------------------------- case 2


def _key(column: str, path: list[tuple[str, str]], group: str = "right") -> FindingColumn:
    nodes = tuple(_uid(n) for n, _ in path)
    origin = Origin(nodes[-1], path[-1][1], "source", nodes, columns=tuple(c for _, c in path))
    return FindingColumn(column, nodes[1], "one_side_key", (origin,), group)


def _case_2(*columns: FindingColumn) -> Finding:
    return Finding(2, _uid("mart"), "a.id = b.id", columns)


def _status(finding: Finding, *tests: TestRecord, **kw: Any) -> str:
    index = TestIndex(tests, kw.get("constraints", ()), "duckdb")
    return Coverage(index).finding(finding).status


KEY = [("mart", "id"), ("stg", "id"), ("orders", "order_id")]


def test_case_2_unique_on_the_key() -> None:
    finding = _case_2(_key("id", KEY))
    assert _status(finding) == "missing"
    assert _status(finding, _test("unique", "stg", "id")) == "covered"
    assert _status(finding, _test("unique", "orders", "order_id")) == "covered"
    assert _status(finding, _test("unique", "stg", "other")) == "missing"
    assert _status(finding, _test("not_null", "stg", "id")) == "missing"
    assert _status(finding, _test("unique", "stg", "id", severity="warn")) == "weakly_covered"


def test_case_2_unique_on_a_subset_of_a_composite_key() -> None:
    finding = _case_2(
        _key("id", KEY), _key("day", [("mart", "day"), ("stg", "day"), ("orders", "day")])
    )
    assert _status(finding, _test("unique", "stg", "id")) == "covered"
    combo = _test(
        "unique_combination_of_columns",
        "orders",
        None,
        namespace="dbt_utils",
        kwargs={"combination_of_columns": ["order_id", "day"]},
    )
    assert _status(finding, combo) == "covered"
    wider = _test(
        "unique_combination_of_columns",
        "orders",
        None,
        namespace="dbt_utils",
        kwargs={"combination_of_columns": ["order_id", "day", "x"]},
    )
    assert _status(finding, wider) == "missing"
    pk = ConstraintRecord(_uid("stg"), "primary_key", ("id", "day"))
    assert _status(finding, constraints=[pk]) == "covered"


def test_case_2_both_sides_need_their_own_test() -> None:
    finding = _case_2(
        _key("id", KEY, "left"),
        _key("id", [("mart", "id"), ("other", "id")], "right"),
    )
    assert _status(finding, _test("unique", "stg", "id")) == "partially_covered"
    tests = (_test("unique", "stg", "id"), _test("unique", "other", "id"))
    assert _status(finding, *tests) == "covered"


def test_case_2_path_stops_at_the_test() -> None:
    finding = Coverage(TestIndex([_test("unique", "stg", "id")], (), "duckdb")).finding(
        _case_2(_key("id", KEY))
    )
    (column,) = finding.columns
    assert column.coverage is not None
    assert column.coverage.paths[0].path == (_uid("mart"), _uid("stg"))


# ------------------------------------------------------------------- combine, exceptions


@pytest.mark.parametrize(
    ("parts", "status"),
    [
        (["covered", "covered"], "covered"),
        (["covered", "weakly_covered"], "weakly_covered"),
        (["covered", "missing"], "partially_covered"),
        (["weakly_covered", "missing"], "partially_covered"),
        (["missing", "missing"], "missing"),
        ([], "missing"),
    ],
)
def test_combine(parts: list[Any], status: str) -> None:
    assert combine(parts) == status


def _matcher(**entry: Any) -> Matcher:
    loaded = LoadedException(ExceptionEntry.model_validate(entry), "x.yml:1")
    return Matcher(ExceptionSet([loaded]), "duckdb", names={_uid("mart"): "mart"})


def test_exception_applies_to_a_missing_finding(chain: Project) -> None:
    finding = _one(chain, "mart", 21)
    applied = apply_exc([finding], _matcher(case=21, model="mart", reason="r"))
    assert applied.findings[0].status == "exception"
    assert applied.orphaned == []


def test_covered_finding_leaves_its_exception_orphaned(chain: Project) -> None:
    finding = _one(chain, "mart", 21, _test("not_null", "stg", "order_amount"))
    applied = apply_exc([finding], _matcher(case=21, model="mart", reason="r"))
    assert applied.findings[0].status == "covered"
    assert [o.entry.reason for o in applied.orphaned] == ["r"]


def test_unmatched_finding_keeps_its_coverage_status(chain: Project) -> None:
    finding = _one(chain, "mart", 21, _test("not_null", "stg", "order_amount", severity="warn"))
    applied = apply_exc([finding], _matcher(case=22, model="mart", reason="r"))
    assert applied.findings[0].status == "weakly_covered"
