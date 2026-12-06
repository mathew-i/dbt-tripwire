"""Coverage (stage 2): does a declarative dbt test on the column's path prevent the problem?

For every finding column the upstream walk (`tripwire.lineage`) gives one or more origins, each
with the path of nodes and the column's name at every node. Coverage looks for tests at each
node of that path, from the relation the finding reads the column from up to the origin, and
stops at the first sufficient test: nodes above it are not part of the coverage path. Tests on
the finding model itself or on models downstream of it are never on the path, so they do not
count. Singular tests are not in the test index, so they do not count either.

| Case                      | Sufficient test on a path column                                 |
| ------------------------- | ---------------------------------------------------------------- |
| 1, 13, 17, 21, 22, 44, 58 | a `not_null_tests` test; a `not_null` or `primary_key` constraint |
| 2                         | a `uniqueness_tests` test, or a `primary_key` / `unique`         |
|                           | constraint, on the "one" side key or a subset of it              |
| 5                         | a `relationship_tests` test from the left key to the right key,  |
|                           | and not_null (as above) on the filtered right column             |

The test names come from `tripwire.yml`, so custom generic tests can be added there. A weak
test (`severity: warn`, a `where` config, disabled for the target, a constraint without an
enforced contract) does not stop the walk: it is recorded and the walk goes on, because a full
test may exist further up. A `WHERE col IS NOT NULL` that stopped the walk
(`guarded_by_filter`) counts as a sufficient guard: NULL cannot reach the finding.

Statuses, per path (one per origin), per column and per finding:

- `covered`: a sufficient test on every path;
- `weakly_covered`: only weak tests on some path (a warning, not a failure);
- `partially_covered`: the finding needs several tests (several columns, or case 5's two
  tests) and only some exist; fails;
- `missing`: the origin is reached without a test; fails. The origin is where to add one.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Literal

from tripwire.config import TripwireConfig
from tripwire.lineage import Origin
from tripwire.rules.base import Finding, FindingColumn
from tripwire.sqlutil import normalize_column
from tripwire.tests_index import TestIndex

PathStatus = Literal["covered", "weakly_covered", "missing"]
CoverageStatus = Literal["covered", "weakly_covered", "partially_covered", "missing"]
FAILING_COVERAGE: frozenset[str] = frozenset({"missing", "partially_covered"})

NOT_NULL_CONSTRAINTS = frozenset({"not_null", "primary_key"})
UNIQUE_CONSTRAINTS = frozenset({"primary_key", "unique"})
FILTER_GUARD = "IS NOT NULL filter"
_RANK: dict[str, int] = {"covered": 0, "weakly_covered": 1, "missing": 2}


@dataclass(frozen=True)
class TestHit:
    """A test (or constraint, or NULL filter) found on a column's path."""

    __test__ = False  # not a pytest class

    name: str
    """Test name (`namespace.name` for package tests), `<type> constraint` or
    `IS NOT NULL filter`."""
    node: str
    """unique_id of the node the test is attached to."""
    column: str
    """The tested column at that node; comma-separated for a multi-column key."""
    test_id: str | None = None
    weak_reason: str = ""
    """Empty for a sufficient test; otherwise why it is weak."""

    def describe(self) -> str:
        short = self.node.rsplit(".", 1)[-1]
        text = f"{self.name} on {short}.{self.column}"
        return f"{text} ({self.weak_reason})" if self.weak_reason else text


@dataclass(frozen=True)
class PathCoverage:
    """Coverage along the path of one origin."""

    origin: Origin
    status: PathStatus
    test: TestHit | None
    """The first sufficient test; None unless `covered`."""
    weak: tuple[TestHit, ...]
    """Weak tests found on the way, nearest first."""
    path: tuple[str, ...]
    """Nodes walked: from the finding model to the test's node, or to the origin."""


@dataclass(frozen=True)
class ColumnCoverage:
    status: PathStatus
    paths: tuple[PathCoverage, ...]
    """One per origin (UNION branches)."""
    requirement: str = ""
    """What was looked for: `not_null`, `unique`, `relationships`."""

    def tests(self) -> list[TestHit]:
        """Sufficient tests first, then weak ones; no repeats."""
        out: list[TestHit] = []
        for hit in [p.test for p in self.paths if p.test] + [w for p in self.paths for w in p.weak]:
            if hit not in out:
                out.append(hit)
        return out


def worst(statuses: Iterable[PathStatus]) -> PathStatus:
    return max(statuses, key=_RANK.__getitem__, default="missing")


def combine(statuses: Sequence[PathStatus]) -> CoverageStatus:
    """Finding status from the statuses of the tests it needs (one per column or part)."""
    if not statuses or all(s == "missing" for s in statuses):
        return "missing"
    if all(s == "covered" for s in statuses):
        return "covered"
    if "missing" in statuses:
        return "partially_covered"
    return "weakly_covered"


class Coverage:
    """Computes coverage for findings; one instance per scan."""

    def __init__(
        self, tests: TestIndex, config: TripwireConfig | None = None, dialect: str = ""
    ) -> None:
        self.tests = tests
        self.config = config or TripwireConfig()
        self.dialect = dialect or tests.dialect

    def apply(self, findings: Iterable[Finding]) -> list[Finding]:
        """Set `coverage_status`, `status` and every column's `coverage`."""
        return [self.finding(f) for f in findings]

    def finding(self, finding: Finding) -> Finding:
        if finding.case == 2:
            columns, status = self._case_2(finding)
        elif finding.case == 5:
            columns, status = self._case_5(finding)
        else:
            columns = tuple(self._not_null_column(c) for c in finding.columns)
            status = combine([_status(c) for c in columns])
        return replace(finding, columns=columns, coverage_status=status, status=status)

    # ------------------------------------------------------------------------- not_null

    def _not_null_column(self, column: FindingColumn) -> FindingColumn:
        paths = tuple(self._not_null_path(o) for o in column.origins)
        coverage = ColumnCoverage(worst(p.status for p in paths), paths, "not_null")
        return replace(column, coverage=coverage)

    def _not_null_path(self, origin: Origin) -> PathCoverage:
        weak: list[TestHit] = []
        for index, (node, column) in _upstream(origin):
            hits = self._not_null_hits(node, column)
            found = _first_sufficient(hits)
            if found is not None:
                return PathCoverage(origin, "covered", found, tuple(weak), origin.path[: index + 1])
            weak.extend(hits)
        if origin.kind == "guarded_by_filter":
            guard = TestHit(FILTER_GUARD, origin.node, origin.column)
            return PathCoverage(origin, "covered", guard, tuple(weak), origin.path)
        return _uncovered(origin, weak)

    def _not_null_hits(self, node: str, column: str) -> list[TestHit]:
        hits = [
            TestHit(t.full_name, node, column, t.unique_id, t.weak_reason)
            for t in self.tests.column_tests(node, column, self.config.not_null_tests)
        ]
        for constraint in self.tests.constraints_for(node):
            if constraint.type in NOT_NULL_CONSTRAINTS and column in constraint.columns:
                name = f"{constraint.type} constraint"
                hits.append(TestHit(name, node, column, None, constraint.weak_reason))
        return hits

    # --------------------------------------------------------------------------- case 2

    def _case_2(self, finding: Finding) -> tuple[tuple[FindingColumn, ...], CoverageStatus]:
        groups: dict[str, list[FindingColumn]] = {}
        for column in finding.columns:
            groups.setdefault(column.group, []).append(column)
        out: dict[int, FindingColumn] = {}
        statuses: list[PathStatus] = []
        for group in groups.values():
            covered = self._unique_group(group)
            statuses.extend(_status(c) for c in covered)
            for original, column in zip(group, covered, strict=True):
                out[id(original)] = column
        columns = tuple(out[id(c)] for c in finding.columns)
        return columns, combine(statuses)

    def _unique_group(self, group: Sequence[FindingColumn]) -> list[FindingColumn]:
        """Key columns of one join side: a uniqueness test on a subset of the key, at a node
        every key column passes through."""
        names: list[dict[str, str]] = []
        for column in group:
            at: dict[str, str] = {}
            for origin in column.origins:
                for _, (node, name) in _upstream(origin):
                    at.setdefault(node, name)
            names.append(at)
        first = group[0].origins[0] if group[0].origins else None
        order = [node for _, (node, _) in _upstream(first)] if first else []
        common = [n for n in order if all(n in at for at in names)]

        weak: list[TestHit] = []
        found: TestHit | None = None
        for node in common:
            hits = self._unique_hits(node, frozenset(at[node] for at in names))
            found = _first_sufficient(hits)
            if found is not None:
                break
            weak.extend(hits)

        out: list[FindingColumn] = []
        for column in group:
            paths: list[PathCoverage] = []
            for origin in column.origins:
                if found is not None and found.node in origin.path:
                    stop = origin.path.index(found.node)
                    paths.append(
                        PathCoverage(origin, "covered", found, tuple(weak), origin.path[: stop + 1])
                    )
                else:
                    paths.append(_uncovered(origin, weak))
            status = worst(p.status for p in paths)
            out.append(replace(column, coverage=ColumnCoverage(status, tuple(paths), "unique")))
        return out

    def _unique_hits(self, node: str, key: frozenset[str]) -> list[TestHit]:
        hits: list[TestHit] = []
        for test in self.tests.for_node(node):
            kwarg = self.config.uniqueness_tests.get(test.full_name)
            if kwarg is None:
                continue
            columns = self.tests.test_columns(test, kwarg)
            if columns and columns <= key:
                name, reason = test.full_name, test.weak_reason
                hits.append(TestHit(name, node, _joined(columns), test.unique_id, reason))
        for constraint in self.tests.constraints_for(node):
            columns = frozenset(constraint.columns)
            if constraint.type in UNIQUE_CONSTRAINTS and columns and columns <= key:
                name = f"{constraint.type} constraint"
                hits.append(TestHit(name, node, _joined(columns), None, constraint.weak_reason))
        return hits

    # --------------------------------------------------------------------------- case 5

    def _case_5(self, finding: Finding) -> tuple[tuple[FindingColumn, ...], CoverageStatus]:
        """Both required: `relationships` from the left key to the right key, and not_null on
        the filtered right column."""
        targets = {
            step for column in finding.related for o in column.origins for _, step in _upstream(o)
        }
        columns: list[FindingColumn] = []
        keys: list[PathStatus] = []
        filtered: list[PathStatus] = []
        for column in finding.columns:
            if column.role == "join_key_left":
                column = self._relationship_column(column, targets)
                keys.append(_status(column))
            else:
                column = self._not_null_column(column)
                filtered.append(_status(column))
            columns.append(column)
        parts = [worst(keys) if keys else "missing", worst(filtered) if filtered else "missing"]
        return tuple(columns), combine(parts)

    def _relationship_column(
        self, column: FindingColumn, targets: set[tuple[str, str]]
    ) -> FindingColumn:
        paths: list[PathCoverage] = []
        for origin in column.origins:
            weak: list[TestHit] = []
            result: PathCoverage | None = None
            for index, (node, name) in _upstream(origin):
                hits = self._relationship_hits(node, name, targets)
                found = _first_sufficient(hits)
                if found is not None:
                    path = origin.path[: index + 1]
                    result = PathCoverage(origin, "covered", found, tuple(weak), path)
                    break
                weak.extend(hits)
            paths.append(result or _uncovered(origin, weak))
        status = worst(p.status for p in paths)
        return replace(column, coverage=ColumnCoverage(status, tuple(paths), "relationships"))

    def _relationship_hits(
        self, node: str, column: str, targets: set[tuple[str, str]]
    ) -> list[TestHit]:
        hits: list[TestHit] = []
        for test in self.tests.for_node(node):
            kwarg = self.config.relationship_tests.get(test.full_name)
            if kwarg is None or test.column != column:
                continue
            field = test.kwargs.get(kwarg)
            if not isinstance(field, str):
                continue
            field = normalize_column(field, self.dialect)
            if any((target, field) in targets for target in test.related_nodes):
                hits.append(TestHit(test.full_name, node, column, test.unique_id, test.weak_reason))
        return hits


def _upstream(origin: Origin) -> list[tuple[int, tuple[str, str]]]:
    """`(index in path, (node, column))` for every node above the finding model."""
    return list(enumerate(origin.steps()))[1:]


def _first_sufficient(hits: Iterable[TestHit]) -> TestHit | None:
    return next((h for h in hits if not h.weak_reason), None)


def _uncovered(origin: Origin, weak: Sequence[TestHit]) -> PathCoverage:
    status: PathStatus = "weakly_covered" if weak else "missing"
    return PathCoverage(origin, status, None, tuple(weak), origin.path)


def _status(column: FindingColumn) -> PathStatus:
    return column.coverage.status if column.coverage is not None else "missing"


def _joined(columns: Iterable[str]) -> str:
    return ",".join(sorted(columns))
