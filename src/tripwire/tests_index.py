"""Inventory of declarative dbt tests and contract constraints.

Phase 3 uses it to find uniqueness (join cardinality); Phase 6 extends it for coverage.
Singular tests (no `test_metadata`) are ignored.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from tripwire.sqlutil import normalize_column

UNIQUE_CONSTRAINTS = frozenset({"primary_key", "unique"})


@dataclass(frozen=True)
class TestRecord:
    __test__ = False  # not a pytest class

    unique_id: str
    name: str
    namespace: str | None
    node_id: str
    """The model, source, seed or snapshot the test is attached to."""
    column: str | None
    """Normalized column name, for column-level tests."""
    kwargs: Mapping[str, Any] = field(default_factory=dict)
    severity: str = "error"
    where: str | None = None
    enabled: bool = True

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name


@dataclass(frozen=True)
class ConstraintRecord:
    node_id: str
    type: str
    columns: tuple[str, ...]


@dataclass(frozen=True)
class UniqueKey:
    node_id: str
    columns: frozenset[str]
    source: str
    """Test name (e.g. `unique`) or `<type> constraint`."""
    test_id: str | None = None


class TestIndex:
    __test__ = False  # not a pytest class

    def __init__(
        self,
        tests: Iterable[TestRecord] = (),
        constraints: Iterable[ConstraintRecord] = (),
        dialect: str = "duckdb",
    ) -> None:
        self.dialect = dialect
        self.tests = list(tests)
        self.constraints = list(constraints)
        self._by_node: dict[str, list[TestRecord]] = {}
        for test in self.tests:
            self._by_node.setdefault(test.node_id, []).append(test)
        self._constraints_by_node: dict[str, list[ConstraintRecord]] = {}
        for constraint in self.constraints:
            self._constraints_by_node.setdefault(constraint.node_id, []).append(constraint)

    def for_node(self, node_id: str) -> list[TestRecord]:
        return list(self._by_node.get(node_id, ()))

    def for_column(self, node_id: str, column: str) -> list[TestRecord]:
        return [t for t in self._by_node.get(node_id, ()) if t.column == column]

    def unique_keys(self, node_id: str, uniqueness_tests: Mapping[str, str]) -> list[UniqueKey]:
        """Column sets the node is known to be unique on.

        Counted: enabled tests from `uniqueness_tests` without a `where` config (a filtered
        test proves uniqueness only for a subset of rows), and `primary_key` / `unique`
        constraints. A `severity: warn` test still counts: it states the intended grain.
        """
        keys: list[UniqueKey] = []
        for test in self._by_node.get(node_id, ()):
            kwarg = uniqueness_tests.get(test.full_name)
            if kwarg is None or not test.enabled or test.where:
                continue
            columns = self._test_columns(test, kwarg)
            if columns:
                keys.append(UniqueKey(node_id, columns, test.full_name, test.unique_id))
        for constraint in self._constraints_by_node.get(node_id, ()):
            if constraint.type in UNIQUE_CONSTRAINTS and constraint.columns:
                keys.append(
                    UniqueKey(
                        node_id, frozenset(constraint.columns), f"{constraint.type} constraint"
                    )
                )
        return keys

    def _test_columns(self, test: TestRecord, kwarg: str) -> frozenset[str]:
        if kwarg == "column_name":
            return frozenset([test.column]) if test.column else frozenset()
        value = test.kwargs.get(kwarg)
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return frozenset()
        return frozenset(normalize_column(v, self.dialect) for v in value)


def _attached_node(raw: Mapping[str, Any]) -> str | None:
    attached = raw.get("attached_node")
    if attached:
        return str(attached)
    # Source tests have no attached_node; the source is the only dependency.
    deps = [d for d in (raw.get("depends_on") or {}).get("nodes") or [] if d.startswith("source.")]
    return deps[0] if len(deps) == 1 else None


def build_test_index(manifest: Mapping[str, Any], dialect: str) -> TestIndex:
    tests: list[TestRecord] = []
    for raw in (manifest.get("nodes") or {}).values():
        if raw.get("resource_type") != "test" or not raw.get("test_metadata"):
            continue
        node_id = _attached_node(raw)
        if node_id is None:
            continue
        meta = raw["test_metadata"]
        config = raw.get("config") or {}
        column = raw.get("column_name")
        tests.append(
            TestRecord(
                unique_id=raw["unique_id"],
                name=meta["name"],
                namespace=meta.get("namespace"),
                node_id=node_id,
                column=normalize_column(column, dialect) if column else None,
                kwargs=meta.get("kwargs") or {},
                severity=str(config.get("severity") or "error").lower(),
                where=config.get("where"),
                enabled=config.get("enabled", True) is not False,
            )
        )

    constraints: list[ConstraintRecord] = []
    for raw in (manifest.get("nodes") or {}).values():
        if raw.get("resource_type") not in ("model", "snapshot"):
            continue
        unique_id = raw["unique_id"]
        for constraint in raw.get("constraints") or []:
            columns = tuple(normalize_column(c, dialect) for c in constraint.get("columns") or [])
            constraints.append(ConstraintRecord(unique_id, constraint.get("type", ""), columns))
        for name, column in (raw.get("columns") or {}).items():
            for constraint in column.get("constraints") or []:
                constraints.append(
                    ConstraintRecord(
                        unique_id,
                        constraint.get("type", ""),
                        (normalize_column(column.get("name") or name, dialect),),
                    )
                )
    return TestIndex(tests, constraints, dialect)
