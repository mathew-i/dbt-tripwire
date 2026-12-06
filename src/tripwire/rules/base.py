"""Shared types for detection rules: `Finding`, `Rule` and the per-model context."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, Protocol

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, traverse_scope

from tripwire.artifacts import RelationLookup, table_key
from tripwire.cardinality import Cardinality
from tripwire.lineage import Lineage, Origin, TraceMode
from tripwire.parsing import ParsedModel
from tripwire.sqlutil import leaf_scopes, unwrap_null_preserving

if TYPE_CHECKING:
    from tripwire.coverage import ColumnCoverage, TestHit

Semantics = Literal["duckdb", "snowflake"]


@dataclass(frozen=True)
class FindingColumn:
    column: str
    """Column name as it is read in the finding model (normalized for the dialect)."""
    relation: str
    """unique_id of the node the column is read from. When the column is computed inside the
    finding model (or comes from several relations), this is the finding model itself."""
    role: str
    """The column's part in the pattern, e.g. `key_left`, `operand`, `partition`."""
    origins: tuple[Origin, ...] = field(default=(), compare=False)
    """Where the upstream walk stops (Phase 4); one per UNION branch. Empty without lineage."""
    group: str = field(default="", compare=False)
    """Case 2: the join side (`left` / `right`) the key column belongs to."""
    coverage: ColumnCoverage | None = field(default=None, compare=False)
    """The tests that protect this column (Phase 6); None before coverage is computed."""


@dataclass(frozen=True)
class Finding:
    case: int
    model: str
    """unique_id of the model the pattern was found in."""
    snippet: str
    """The SQL of the matched expression, as rendered from the qualified tree."""
    columns: tuple[FindingColumn, ...]
    expression: str = field(default="", compare=False)
    """Normalized SQL of the expression; used for deduplication."""
    note: str = ""
    one_side: str = ""
    """Case 2: `left`, `right` or `both`."""
    evidence: str = ""
    """Case 2: what proves the "one" side (`profile`, `fallback_tested`,
    `fallback_sql_shape`); `left:<kind> right:<kind>` when both sides are "one"."""
    left_dup_ratio: float | None = None
    """Case 2: measured share of duplicated keys on the left side; None when not profiled."""
    right_dup_ratio: float | None = None
    """Case 2: the same for the right side."""
    profiled: bool = True
    """Case 2: False when a "one" side was decided by the fallback (tests, SQL shape)."""
    related: tuple[FindingColumn, ...] = field(default=(), compare=False)
    """Columns coverage needs that are not reported: case 5's right join key, the target of
    the `relationships` test from the left key."""
    coverage_status: str = field(default="", compare=False)
    """`covered`, `weakly_covered`, `partially_covered` or `missing` (Phase 6, see
    `tripwire.coverage`); empty before coverage is computed."""
    status: str = field(default="open", compare=False)
    """The coverage status, or `exception` / `exception_expired` when an exception matches
    (see `tripwire.exceptions`). `open` before coverage is computed."""
    exception_reason: str = field(default="", compare=False)
    exception_source: str = field(default="", compare=False)
    """Where the matching exception entry is written (`path:line`)."""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.model, self.case, (c.column for c in self.columns), self.expression)

    def tests(self) -> list[TestHit]:
        """Tests found on the finding's paths: sufficient ones first, then weak ones."""
        hits: list[TestHit] = []
        for column in self.columns:
            if column.coverage is not None:
                hits.extend(h for h in column.coverage.tests() if h not in hits)
        return sorted(hits, key=lambda h: bool(h.weak_reason))

    @property
    def test_name(self) -> str:
        tests = self.tests()
        return tests[0].name if tests else ""

    @property
    def test_node(self) -> str:
        tests = self.tests()
        return tests[0].node if tests else ""

    @property
    def test_column(self) -> str:
        tests = self.tests()
        return tests[0].column if tests else ""

    def dedupe_key(self) -> tuple[str, int, str, tuple[FindingColumn, ...]]:
        return (self.model, self.case, self.expression, tuple(sorted(set(self.columns), key=_ck)))


def fingerprint(model: str, case: int, columns: Iterable[str], expression: str) -> str:
    """Short hash of a finding: model unique_id, case, column names, normalized expression.

    `expression` is the finding's normalized SQL (`sqlutil.normalized_expression`, sqlglot
    `normalize=True`, no comments), so the fingerprint survives reformatting (whitespace,
    keyword and identifier case) and changes when the expression changes.
    """
    text = "|".join((model, str(case), ",".join(sorted(set(columns))), expression))
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def _ck(c: FindingColumn) -> tuple[str, str, str]:
    return (c.role, c.column, c.relation)


@dataclass
class ModelContext:
    """Everything a rule needs to look at one parsed model."""

    model: ParsedModel
    relations: RelationLookup
    dialect: str
    semantics: Semantics = "snowflake"
    cardinality: Cardinality | None = None
    lineage: Lineage | None = None
    """Upstream walk for finding columns; without it `FindingColumn.origins` stays empty."""
    stats: Counter[str] = field(default_factory=Counter)
    """Counters for the scan summary, e.g. `many_to_many` joins dropped by case 2."""
    _scopes: dict[int, Scope] = field(default_factory=dict, init=False, repr=False)
    _select_scopes: dict[int, Scope] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        for scope in traverse_scope(self.model.tree):
            self._select_scopes.setdefault(id(scope.expression), scope)
            for column in scope.columns:
                self._scopes.setdefault(id(column), scope)

    def scope_of(self, query: exp.Expr) -> Scope | None:
        """The scope whose expression is `query` (a SELECT in this model)."""
        return self._select_scopes.get(id(query))

    @property
    def tree(self) -> exp.Expr:
        return self.model.tree

    @property
    def unique_id(self) -> str:
        return self.model.node.unique_id

    # ------------------------------------------------------------------ column resolution

    def relation_of(self, column: exp.Column) -> str:
        """unique_id of the node `column` is read from, following pass-through CTE columns.

        Falls back to the finding model itself when the column is computed in this model,
        comes from several relations (a UNION of different tables) or cannot be resolved.
        """
        scope = self._scopes.get(id(column))
        if scope is None:
            return self.unique_id
        found = self._resolve(column.name, column.table, scope, depth=0)
        if found is None or len(found) != 1:
            return self.unique_id
        return next(iter(found))

    def _resolve(self, name: str, table: str, scope: Scope, depth: int) -> set[str] | None:
        if depth > 50:
            return None
        current: Scope | None = scope
        while current is not None and table not in current.sources:
            current = current.parent
        if current is None:
            return None
        source = current.sources[table]
        if isinstance(source, exp.Table):
            unique_id = self.relations.resolve(table_key(source), self.model.node.depends_on)
            return {unique_id} if unique_id else None
        if isinstance(source, Scope):
            return self._resolve_projection(source, name, depth + 1)
        return None

    def _resolve_projection(self, scope: Scope, name: str, depth: int) -> set[str] | None:
        branches = list(leaf_scopes(scope))
        first = branches[0].expression
        if not isinstance(first, exp.Select):
            return None
        names = first.named_selects
        if name not in names:
            return None
        index = names.index(name)
        out: set[str] = set()
        for branch in branches:
            select = branch.expression
            if not isinstance(select, exp.Select) or index >= len(select.selects):
                return None
            inner = unwrap_null_preserving(select.selects[index].unalias())
            if not isinstance(inner, exp.Column):
                return None
            found = self._resolve(inner.name, inner.table, branch, depth)
            if found is None:
                return None
            out |= found
        return out

    def finding_columns(
        self,
        columns: Iterable[exp.Column],
        role: str,
        *,
        mode: TraceMode = "null",
        outer_join_stop: bool = True,
        group: str = "",
    ) -> list[FindingColumn]:
        """Finding columns for `columns`, with their origins when lineage is on.

        `mode="grain"` is case 2's walk; `outer_join_stop=False` traces a column read after an
        outer join into its relation anyway (case 5). `group` is case 2's join side.
        """
        return [
            FindingColumn(
                c.name,
                self.relation_of(c),
                role,
                self._origins(c, mode=mode, outer_join_stop=outer_join_stop),
                group,
            )
            for c in columns
        ]

    def _origins(
        self, column: exp.Column, *, mode: TraceMode, outer_join_stop: bool
    ) -> tuple[Origin, ...]:
        if self.lineage is None:
            return ()
        return self.lineage.trace(
            self.model,
            column,
            scope=self._scopes.get(id(column)),
            mode=mode,
            outer_join_stop=outer_join_stop,
        )


class Rule(Protocol):
    case: int

    def detect(self, ctx: ModelContext) -> list[Finding]: ...
