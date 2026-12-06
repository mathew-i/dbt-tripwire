"""Inventory of declarative dbt tests and contract constraints.

Phase 3 uses it to find uniqueness (join cardinality); Phase 6 uses it for coverage: which
tests sit on a column, and whether they are weak (`severity: warn`, a `where` config, disabled
for the target the manifest was built for, or a constraint without an enforced contract).
Singular tests (no `test_metadata`) are ignored.
"""

from __future__ import annotations

import re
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
    depends_on: tuple[str, ...] = ()
    """Nodes the test reads: the attached node and, for `relationships`, the related one."""

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name

    @property
    def weak_reason(self) -> str:
        """Why the test does not fully protect the column; empty when it does."""
        reasons = []
        if not self.enabled:
            reasons.append("disabled")
        if self.severity == "warn":
            reasons.append("severity warn")
        if self.where:
            reasons.append("where")
        return ", ".join(reasons)

    @property
    def related_nodes(self) -> tuple[str, ...]:
        """Dependencies other than the attached node (`to` of a `relationships` test)."""
        return tuple(n for n in self.depends_on if n != self.node_id)


@dataclass(frozen=True)
class ConstraintRecord:
    node_id: str
    type: str
    columns: tuple[str, ...]
    enforced: bool = True
    """The node's contract is enforced; dbt applies constraints only then."""

    @property
    def weak_reason(self) -> str:
        return "" if self.enforced else "contract not enforced"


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

    def constraints_for(self, node_id: str) -> list[ConstraintRecord]:
        return list(self._constraints_by_node.get(node_id, ()))

    def column_tests(self, node_id: str, column: str, names: Mapping[str, str]) -> list[TestRecord]:
        """Tests from `names` (test name -> kwarg naming the column) on `column` of `node_id`.

        Weak tests (disabled, `severity: warn`, `where`) are included; see `weak_reason`.
        """
        out = []
        for test in self._by_node.get(node_id, ()):
            kwarg = names.get(test.full_name)
            if kwarg is not None and column in self.test_columns(test, kwarg):
                out.append(test)
        return out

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
            columns = self.test_columns(test, kwarg)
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

    def test_columns(self, test: TestRecord, kwarg: str) -> frozenset[str]:
        """Normalized columns named by `kwarg` of `test` (`column_name`: the attached column)."""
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


_REF = re.compile(r"""\bref\(\s*['"]([^'"]+)['"]\s*\)""")
_SOURCE = re.compile(r"""\bsource\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)""")


class _Names:
    """Model and source unique_ids by name, for disabled tests (dbt does not resolve them)."""

    def __init__(self, manifest: Mapping[str, Any]) -> None:
        self.refs: dict[str, str] = {}
        self.sources: dict[tuple[str, str], str] = {}
        for raw in (manifest.get("nodes") or {}).values():
            if raw.get("resource_type") in ("model", "seed", "snapshot"):
                self.refs.setdefault(raw["name"], raw["unique_id"])
        for raw in (manifest.get("sources") or {}).values():
            self.sources[(raw["source_name"], raw["name"])] = raw["unique_id"]

    def resolve(self, text: str) -> str | None:
        if match := _SOURCE.search(text):
            return self.sources.get((match.group(1), match.group(2)))
        if match := _REF.search(text):
            return self.refs.get(match.group(1))
        return None


def _disabled_attached_node(raw: Mapping[str, Any], names: _Names) -> str | None:
    """The tested node of a disabled test: from the `model` kwarg (`ref(...)`/`source(...)`)."""
    model = ((raw.get("test_metadata") or {}).get("kwargs") or {}).get("model")
    return names.resolve(model) if isinstance(model, str) else None


def _test_record(
    raw: Mapping[str, Any], dialect: str, *, names: _Names | None = None
) -> TestRecord | None:
    """A test record; `names` is given for disabled tests, whose refs dbt leaves unresolved."""
    if raw.get("resource_type") != "test" or not raw.get("test_metadata"):
        return None
    disabled = names is not None
    node_id = _attached_node(raw) or (
        _disabled_attached_node(raw, names) if names is not None else None
    )
    if node_id is None:
        return None
    meta = raw["test_metadata"]
    config = raw.get("config") or {}
    column = raw.get("column_name")
    return TestRecord(
        unique_id=raw["unique_id"],
        name=meta["name"],
        namespace=meta.get("namespace"),
        node_id=node_id,
        column=normalize_column(column, dialect) if column else None,
        kwargs=meta.get("kwargs") or {},
        severity=str(config.get("severity") or "error").lower(),
        where=config.get("where"),
        enabled=not disabled and config.get("enabled", True) is not False,
        depends_on=tuple((raw.get("depends_on") or {}).get("nodes") or ()),
    )


def build_test_index(manifest: Mapping[str, Any], dialect: str) -> TestIndex:
    tests: list[TestRecord] = []
    for raw in (manifest.get("nodes") or {}).values():
        record = _test_record(raw, dialect)
        if record is not None:
            tests.append(record)
    # Tests disabled for the target the manifest was built for (e.g.
    # `enabled: "{{ target.name == 'prod' }}"`): they protect nothing in this target.
    disabled = manifest.get("disabled") or {}
    names = _Names(manifest) if disabled else None
    for versions in disabled.values():
        for raw in versions or []:
            record = _test_record(raw, dialect, names=names)
            if record is not None:
                tests.append(record)

    constraints: list[ConstraintRecord] = []
    for raw in (manifest.get("nodes") or {}).values():
        if raw.get("resource_type") not in ("model", "snapshot"):
            continue
        unique_id = raw["unique_id"]
        contract = (raw.get("config") or {}).get("contract") or raw.get("contract") or {}
        enforced = bool(contract.get("enforced"))
        for constraint in raw.get("constraints") or []:
            columns = tuple(normalize_column(c, dialect) for c in constraint.get("columns") or [])
            constraints.append(
                ConstraintRecord(unique_id, constraint.get("type", ""), columns, enforced)
            )
        for name, column in (raw.get("columns") or {}).items():
            for constraint in column.get("constraints") or []:
                constraints.append(
                    ConstraintRecord(
                        unique_id,
                        constraint.get("type", ""),
                        (normalize_column(column.get("name") or name, dialect),),
                        enforced,
                    )
                )
    return TestIndex(tests, constraints, dialect)
