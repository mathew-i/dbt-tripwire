"""Shared types for detection rules: `Finding`, `Rule` and the per-model context."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal, Protocol

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, traverse_scope

from tripwire.artifacts import RelationLookup, table_key
from tripwire.cardinality import Cardinality
from tripwire.parsing import ParsedModel

Semantics = Literal["duckdb", "snowflake"]

# Functions that return NULL exactly when their (first) argument is NULL. A column under one of
# these is still "the same column" for NULL purposes. Phase 4 moves this list to tripwire.yml.
NULL_PRESERVING_FUNCTIONS: tuple[type[exp.Expr], ...] = (
    exp.Upper,
    exp.Lower,
    exp.Trim,
    exp.Round,
    exp.Abs,
    exp.Substring,
)
NULL_PRESERVING_ANONYMOUS = frozenset({"ltrim", "rtrim"})


@dataclass(frozen=True)
class FindingColumn:
    column: str
    """Column name as it is read in the finding model (normalized for the dialect)."""
    relation: str
    """unique_id of the node the column is read from. When the column is computed inside the
    finding model (or comes from several relations), this is the finding model itself."""
    role: str
    """The column's part in the pattern, e.g. `key_left`, `operand`, `partition`."""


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

    def dedupe_key(self) -> tuple[str, int, str, tuple[FindingColumn, ...]]:
        return (self.model, self.case, self.expression, tuple(sorted(set(self.columns), key=_ck)))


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
        branches = list(_leaf_scopes(scope))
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

    def finding_columns(self, columns: Iterable[exp.Column], role: str) -> list[FindingColumn]:
        return [FindingColumn(c.name, self.relation_of(c), role) for c in columns]


def _leaf_scopes(scope: Scope) -> Iterable[Scope]:
    if scope.set_operation_scopes:
        for child in scope.set_operation_scopes:
            yield from _leaf_scopes(child)
    else:
        yield scope


def is_null_preserving(node: exp.Expr) -> bool:
    if type(node) is exp.Cast:  # TRY_CAST (a Cast subclass) can turn values into NULL
        return True
    if isinstance(node, NULL_PRESERVING_FUNCTIONS):
        return True
    return isinstance(node, exp.Anonymous) and node.name.lower() in NULL_PRESERVING_ANONYMOUS


def unwrap_null_preserving(node: exp.Expr) -> exp.Expr:
    """Strip parentheses and NULL-preserving functions around an expression."""
    while True:
        if isinstance(node, exp.Paren) or is_null_preserving(node):
            inner = node.this if not isinstance(node, exp.Anonymous) else _first(node)
            if not isinstance(inner, exp.Expr):
                return node
            node = inner
        else:
            return node


def _first(node: exp.Expr) -> exp.Expr | None:
    args = node.expressions
    return args[0] if args else None


class Rule(Protocol):
    case: int

    def detect(self, ctx: ModelContext) -> list[Finding]: ...
