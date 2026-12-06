"""Column lineage: walk a finding column upstream to its origin.

The walk starts at a column reference in the finding model and follows it through the model's
CTEs and subqueries (sqlglot scopes of the qualified tree), then into the relation it is read
from, and on through upstream models, until one of these stops:

| What the walk sees                                         | Origin kind         |
| ---------------------------------------------------------- | ------------------- |
| a source or seed                                           | `source`            |
| any expression outside the NULL-preserving allowlist       | `computed`          |
| a column read from the nullable side of an outer join      | `outer_join`        |
| `WHERE col IS NOT NULL` in the SELECT that reads the column | `guarded_by_filter` |
| a Python model or a model that did not parse               | `not_analyzable`    |
| a relation that is not in the manifest, or a cycle         | `unresolved`        |
| case 2 only: a SELECT that changes the grain               | `grain_change`      |

Bare columns, aliases, renames and functions from the allowlist (`tripwire.yml`
`null_preserving_functions`) continue. `UNION` branches the walk: one origin per branch.
Snapshots are models here: the walk continues into the snapshot SQL, then its source.

Case 2 uses the `grain` mode: only bare columns continue (`UPPER(id)` can merge two keys), and
the walk stops at the first SELECT that changes the grain: a join, `UNION`, `GROUP BY`,
`DISTINCT`, `QUALIFY` or `UNNEST` / `FLATTEN`. NULL guards and outer joins do not matter there.

A column in a join's `ON` is traced into the joined relation: the outer join stop applies only
to references evaluated after the join (SELECT list, WHERE, windows, later joins).

The walk is a scope walk over the trees `tripwire.parsing` already qualified, not
`sqlglot.lineage.lineage()`: that function re-qualifies the SQL on every call and does not
expose the scope a column is read in, which the outer join and filter stops need.

Results per `(node, column, mode)` are memoized for the whole scan.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Literal

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, build_scope

from tripwire.artifacts import Artifacts, Node, RelationLookup, table_key
from tripwire.config import TripwireConfig
from tripwire.parsing import NotAnalyzable, ParsedModel
from tripwire.sqlutil import (
    DEFAULT_NULL_PRESERVING,
    conjuncts,
    leaf_scopes,
    render,
    unparen,
    unwrap_null_preserving,
    walk_in_select,
)

OriginKind = Literal[
    "source",
    "computed",
    "outer_join",
    "guarded_by_filter",
    "grain_change",
    "not_analyzable",
    "unresolved",
]
TraceMode = Literal["null", "grain"]
"""`null`: NULL-propagation rules (every case but 2). `grain`: case 2, row grain rules."""

_SOURCE_TYPES = frozenset({"source", "seed"})
_MAX_DEPTH = 200


@dataclass(frozen=True)
class Origin:
    """Where the upstream walk of one column stopped."""

    node: str
    """unique_id of the node where the walk stopped."""
    column: str
    """The column's name in that node (its source column for `source`)."""
    kind: OriginKind
    path: tuple[str, ...]
    """Nodes walked, from the finding model to `node`."""
    detail: str = field(default="", compare=False)
    """The computing expression for `computed`, the reason for other stops."""
    columns: tuple[str, ...] = ()
    """The column's name at each node of `path` (renames included); the first one is the name
    the column is read under in the finding model. Coverage (Phase 6) looks up tests by it."""

    def steps(self) -> tuple[tuple[str, str], ...]:
        """`(node, column)` for every node of `path`."""
        return tuple(zip(self.path, self.columns, strict=True))

    def describe(self) -> str:
        short = self.node.rsplit(".", 1)[-1]
        return f"{self.kind} {short}.{self.column}"


class Classification(Enum):
    PASS_THROUGH = "pass_through"
    COMPUTED = "computed"


def classify(
    expression: exp.Expr, allowlist: Collection[str] = DEFAULT_NULL_PRESERVING
) -> tuple[Classification, exp.Column | None]:
    """Classify a projection: a column passed through, or a computed value.

    Aliases, parentheses and functions from `allowlist` are stripped; if a bare column is left,
    it is `PASS_THROUGH` and the column is returned. Anything else is `COMPUTED`.
    """
    inner = unwrap_null_preserving(unparen(expression.unalias()), allowlist)
    if isinstance(inner, exp.Column) and inner.name and inner.name != "*":
        return Classification.PASS_THROUGH, inner
    return Classification.COMPUTED, None


def grain_change(scope: Scope) -> str | None:
    """Why the SELECT of `scope` does not keep its input's grain, or None when it does."""
    if scope.set_operation_scopes or isinstance(scope.expression, exp.SetOperation):
        return "union"
    select = scope.expression
    if not isinstance(select, exp.Select):
        return None
    if select.args.get("joins"):
        return "join"
    if select.args.get("group"):
        return "group by"
    if select.args.get("distinct"):
        return "distinct"
    if select.args.get("qualify"):
        return "qualify"
    from_ = select.args.get("from_")
    parts: list[exp.Expr] = [*select.expressions, *([from_] if from_ is not None else [])]
    for part in parts:
        for node in walk_in_select(part):
            if isinstance(node, exp.Unnest | exp.Explode | exp.Lateral) or (
                isinstance(node, exp.Anonymous) and node.name.lower() == "flatten"
            ):
                return "unnest"
    return None


def nullable_aliases(select: exp.Select) -> dict[str, int]:
    """Aliases on the nullable side of an outer join -> position of the join that makes them so.

    Positions: 0 is the FROM relation, 1.. are the joins in order. LEFT JOIN makes its own
    relation nullable, RIGHT JOIN every relation before it, FULL JOIN both.
    """
    aliases: list[str] = []
    from_ = select.args.get("from_")
    if isinstance(from_, exp.From):
        aliases.append(from_.this.alias_or_name)
    out: dict[str, int] = {}
    for position, join in enumerate(select.args.get("joins") or [], start=1):
        alias = join.alias_or_name
        side = (join.side or "").upper()
        if side in ("LEFT", "FULL"):
            out.setdefault(alias, position)
        if side in ("RIGHT", "FULL"):
            for earlier in aliases:
                out.setdefault(earlier, position)
        aliases.append(alias)
    return out


def _join_position(column: exp.Column, select: exp.Select) -> int | None:
    """Position (1..) of the join whose ON contains `column`; None outside any ON."""
    joins = select.args.get("joins") or []
    node: exp.Expr | None = column
    while node is not None and node is not select:
        parent = node.parent
        if isinstance(node, exp.Join) and parent is select:
            for position, join in enumerate(joins, start=1):
                if join is node:
                    return position
            return None
        node = parent
    return None


def is_outer_join_ref(column: exp.Column, select: exp.Select) -> bool:
    """`column` reads the nullable side of an outer join of `select`, after that join."""
    position = nullable_aliases(select).get(column.table)
    if position is None:
        return False
    in_join = _join_position(column, select)
    return in_join is None or position < in_join


def has_not_null_filter(
    select: exp.Select, column: exp.Column, allowlist: Collection[str] = DEFAULT_NULL_PRESERVING
) -> bool:
    """`select` has a top-level `WHERE … AND column IS NOT NULL`."""
    where = select.args.get("where")
    if not isinstance(where, exp.Where):
        return False
    for predicate in conjuncts(where.this):
        if not isinstance(predicate, exp.Not):
            continue
        is_ = unparen(predicate.this)
        if not isinstance(is_, exp.Is) or not isinstance(is_.expression, exp.Null):
            continue
        _, checked = classify(is_.this, allowlist)
        if checked is not None and checked.name == column.name and checked.table == column.table:
            return True
    return False


@dataclass
class _ModelScopes:
    root: Scope
    by_column: dict[int, Scope]
    by_query: dict[int, Scope]

    @classmethod
    def build(cls, tree: exp.Expr) -> _ModelScopes | None:
        root = build_scope(tree)
        if root is None:
            return None
        by_column: dict[int, Scope] = {}
        by_query: dict[int, Scope] = {}
        for scope in root.traverse():
            by_query.setdefault(id(scope.expression), scope)
            for column in scope.columns:
                by_column.setdefault(id(column), scope)
        return cls(root, by_column, by_query)

    def scope_of(self, column: exp.Column) -> Scope | None:
        scope = self.by_column.get(id(column))
        if scope is not None:
            return scope
        node: exp.Expr | None = column.parent
        while node is not None:
            if id(node) in self.by_query:
                return self.by_query[id(node)]
            node = node.parent
        return None


class Lineage:
    """Upstream walk for finding columns, shared by every model of a scan."""

    def __init__(
        self,
        nodes: Mapping[str, Node],
        relations: RelationLookup,
        parsed: Mapping[str, ParsedModel],
        *,
        not_analyzable: Mapping[str, str] | None = None,
        null_preserving: Iterable[str] = DEFAULT_NULL_PRESERVING,
        dialect: str = "",
    ) -> None:
        self.nodes = nodes
        self.relations = relations
        self.parsed = parsed
        self.not_analyzable = dict(not_analyzable or {})
        self.null_preserving = frozenset(n.lower() for n in null_preserving)
        self.dialect = dialect
        self.stats: Counter[str] = Counter()
        """`walks`: traces started; `node_steps`: (node, column) walks computed;
        `cache_hits`: (node, column) walks answered from the memo."""
        self._memo: dict[tuple[str, str, TraceMode], tuple[Origin, ...]] = {}
        self._active: set[tuple[str, str, TraceMode]] = set()
        self._scopes: dict[str, _ModelScopes | None] = {}

    @classmethod
    def from_artifacts(
        cls,
        artifacts: Artifacts,
        parsed: Iterable[ParsedModel],
        *,
        not_analyzable: Iterable[NotAnalyzable] = (),
        config: TripwireConfig | None = None,
    ) -> Lineage:
        config = config or TripwireConfig()
        return cls(
            artifacts.nodes,
            artifacts.relations,
            {m.node.unique_id: m for m in parsed},
            not_analyzable={n.node.unique_id: n.reason for n in not_analyzable},
            null_preserving=config.null_preserving_functions,
            dialect=artifacts.dialect,
        )

    # --------------------------------------------------------------------------- public

    def trace(
        self,
        model: ParsedModel,
        column: exp.Column,
        *,
        scope: Scope | None = None,
        mode: TraceMode = "null",
        outer_join_stop: bool = True,
    ) -> tuple[Origin, ...]:
        """Origins of `column`, a reference in `model`'s qualified tree.

        `scope` is the scope the column is read in (found in the model's scopes when omitted).
        `outer_join_stop=False` traces a column read after an outer join into its relation
        anyway (case 5 needs the right relation's column).
        """
        self.stats["walks"] += 1
        unique_id = model.node.unique_id
        if scope is None:
            scopes = self._model_scopes(model)
            scope = scopes.scope_of(column) if scopes is not None else None
        if scope is None:
            return (self._stop(unique_id, column.name, "unresolved", "column scope not found"),)
        return _dedupe(
            self._trace_ref(model, scope, column, column.name, mode, outer_join_stop, depth=0)
        )

    def trace_column(
        self, unique_id: str, column: str, mode: TraceMode = "null", depth: int = 0
    ) -> tuple[Origin, ...]:
        """Origins of output column `column` of node `unique_id` (memoized)."""
        key = (unique_id, column, mode)
        cached = self._memo.get(key)
        if cached is not None:
            self.stats["cache_hits"] += 1
            return cached
        if key in self._active or depth > _MAX_DEPTH:
            return (self._stop(unique_id, column, "unresolved", "cycle"),)
        self._active.add(key)
        self.stats["node_steps"] += 1
        try:
            result = _dedupe(self._trace_node(unique_id, column, mode, depth))
        finally:
            self._active.discard(key)
        self._memo[key] = result
        return result

    # -------------------------------------------------------------------------- walking

    def _trace_node(self, unique_id: str, column: str, mode: TraceMode, depth: int) -> list[Origin]:
        node = self.nodes.get(unique_id)
        if node is None:
            return [self._stop(unique_id, column, "unresolved", "node not in manifest")]
        if node.resource_type in _SOURCE_TYPES:
            return [self._stop(unique_id, column, "source")]
        model = self.parsed.get(unique_id)
        if model is None:
            reason = self.not_analyzable.get(unique_id, "not parsed")
            return [self._stop(unique_id, column, "not_analyzable", reason)]
        scopes = self._model_scopes(model)
        if scopes is None:
            return [self._stop(unique_id, column, "not_analyzable", "no SELECT scope")]
        return self._trace_projection(model, scopes.root, column, column, mode, depth)

    def _trace_projection(
        self,
        model: ParsedModel,
        scope: Scope,
        name: str,
        node_column: str,
        mode: TraceMode,
        depth: int,
    ) -> list[Origin]:
        """Origins of output column `name` of `scope` (a SELECT, CTE or UNION in `model`)."""
        unique_id = model.node.unique_id
        if depth > _MAX_DEPTH:
            return [self._stop(unique_id, node_column, "unresolved", "too deep")]
        if mode == "grain":
            reason = grain_change(scope)
            if reason is not None:
                return [self._stop(unique_id, node_column, "grain_change", reason)]
        branches = list(leaf_scopes(scope))
        first = branches[0].expression
        if not isinstance(first, exp.Select) or name not in first.named_selects:
            return [self._stop(unique_id, node_column, "unresolved", f"no column {name}")]
        index = first.named_selects.index(name)
        allowlist = self._allowlist(mode)
        origins: list[Origin] = []
        for branch in branches:
            select = branch.expression
            if not isinstance(select, exp.Select) or index >= len(select.selects):
                origins.append(self._stop(unique_id, node_column, "unresolved", "branch shape"))
                continue
            if mode == "grain" and (reason := grain_change(branch)) is not None:
                origins.append(self._stop(unique_id, node_column, "grain_change", reason))
                continue
            projection = select.selects[index]
            kind, column = classify(projection, allowlist)
            if kind is Classification.COMPUTED or column is None:
                detail = render(projection.unalias(), self.dialect or "")
                origins.append(self._stop(unique_id, node_column, "computed", detail))
                continue
            origins.extend(
                self._trace_ref(model, branch, column, node_column, mode, True, depth + 1)
            )
        return origins

    def _trace_ref(
        self,
        model: ParsedModel,
        scope: Scope,
        column: exp.Column,
        node_column: str,
        mode: TraceMode,
        outer_join_stop: bool,
        depth: int,
    ) -> list[Origin]:
        """Origins of a column reference read in `scope` of `model`."""
        unique_id = model.node.unique_id
        table = column.table
        current: Scope | None = scope
        while current is not None and table not in current.sources:
            current = current.parent
        if current is None:
            return [self._stop(unique_id, node_column, "unresolved", f"no relation {table!r}")]
        select = current.expression
        if mode == "null" and isinstance(select, exp.Select):
            if has_not_null_filter(select, column, self.null_preserving):
                return [self._stop(unique_id, node_column, "guarded_by_filter")]
            if outer_join_stop and is_outer_join_ref(column, select):
                return [self._stop(unique_id, node_column, "outer_join")]
        source = current.sources[table]
        if isinstance(source, Scope):
            return self._trace_projection(model, source, column.name, node_column, mode, depth)
        if isinstance(source, exp.Table):
            upstream = self.relations.resolve(table_key(source), model.node.depends_on)
            if upstream is None:
                detail = f"relation {render(source, self.dialect or '')} not in manifest"
                return [self._stop(unique_id, node_column, "unresolved", detail)]
            return [
                replace(
                    origin, path=(unique_id, *origin.path), columns=(node_column, *origin.columns)
                )
                for origin in self.trace_column(upstream, column.name, mode, depth + 1)
            ]
        return [self._stop(unique_id, node_column, "computed", type(source).__name__)]

    # -------------------------------------------------------------------------- helpers

    def _allowlist(self, mode: TraceMode) -> frozenset[str]:
        return self.null_preserving if mode == "null" else frozenset()

    def _model_scopes(self, model: ParsedModel) -> _ModelScopes | None:
        unique_id = model.node.unique_id
        if unique_id not in self._scopes:
            self._scopes[unique_id] = _ModelScopes.build(model.tree)
        return self._scopes[unique_id]

    @staticmethod
    def _stop(unique_id: str, column: str, kind: OriginKind, detail: str = "") -> Origin:
        return Origin(unique_id, column, kind, (unique_id,), detail, (column,))


def _dedupe(origins: Iterable[Origin]) -> tuple[Origin, ...]:
    seen: set[Origin] = set()
    out: list[Origin] = []
    for origin in origins:
        if origin not in seen:
            seen.add(origin)
            out.append(origin)
    return tuple(out)
