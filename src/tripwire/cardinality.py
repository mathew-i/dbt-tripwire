"""Join cardinality for case 2: which side of a join is the "one" side.

A side is "one" when a row of the other side matches at most one row of it, or almost always
does. The decision for each side:

1. `profile` (decides): group the side's input (a relation, or a CTE / subquery of the model,
   built from the model's own `WITH` clause) by the join key and count keys that repeat (see
   `tripwire.profile`). The side is "one" when
   `duplicates / (duplicates + uniques) <= almost_unique_max_dup_ratio`. A uniqueness test that
   the data contradicts does not make the side "one"; it is kept as `contradicted`.
2. Fallback, only when the profile has no answer (profile off, relation empty or not built,
   query failed):
   - `fallback_tested`: a uniqueness test (`unique`, `dbt_utils.unique_combination_of_columns`,
     …) or a `primary_key` / `unique` constraint on the relation;
   - `fallback_sql_shape`: the relation's SQL makes the key unique: a final `GROUP BY` on it,
     `SELECT DISTINCT`, `QUALIFY ROW_NUMBER() OVER (PARTITION BY key …) = 1` or a
     `WHERE rn = 1` over such a row number. A relation that only projects and filters another
     one (a CTE `select * from x`, a staging model) is unique where its input is, so the check
     continues into the input with the key columns renamed back.

Only bare key columns count (`UPPER(id) = …` can merge two ids).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, build_scope

from tripwire.artifacts import Artifacts, Node, RelationLookup
from tripwire.config import TripwireConfig
from tripwire.parsing import ParsedModel
from tripwire.profile import Profiler, ProfileTarget
from tripwire.sqlutil import conjuncts, join_equalities, join_key_sides, unparen
from tripwire.tests_index import TestIndex

Side = Literal["left", "right", "both", "none"]
EvidenceKind = Literal["profile", "fallback_tested", "fallback_sql_shape"]

_MAX_DEPTH = 40
# Float tolerance for "ratio <= threshold": 2/200 must count as exactly 1%.
_EPSILON = 1e-12


@dataclass(frozen=True)
class Evidence:
    kind: EvidenceKind
    node: str
    """unique_id of the node where the evidence was found (the model itself for its CTEs)."""
    columns: tuple[str, ...]
    """The unique key, in that node's column names."""
    detail: str
    """What proves it: the test name, the SQL shape, the duplicate ratio."""
    relation: str = ""
    """What was looked at, when it is not the node itself (e.g. `model.cte`)."""

    def describe(self) -> str:
        where = self.relation or self.node.rsplit(".", 1)[-1]
        return f"{self.kind}: {self.detail} on {where}({', '.join(self.columns)})"


@dataclass(frozen=True)
class SideCardinality:
    evidence: Evidence | None = None
    """Why the side is "one"; None when it is not."""
    dup_ratio: float | None = None
    """Measured share of duplicated keys; None when the side was not profiled."""
    contradicted: Evidence | None = None
    """Fallback evidence (e.g. a unique test) that the profile contradicts."""

    @property
    def one(self) -> bool:
        return self.evidence is not None

    @property
    def profiled(self) -> bool:
        return self.dup_ratio is not None


@dataclass(frozen=True)
class JoinCardinality:
    side: Side
    left: SideCardinality
    right: SideCardinality
    left_keys: tuple[exp.Column, ...]
    right_keys: tuple[exp.Column, ...]


@dataclass(frozen=True)
class _JoinInputs:
    left_keys: tuple[exp.Column, ...]
    right_keys: tuple[exp.Column, ...]
    right: tuple[object, frozenset[str]] | None
    """(scope source, bare key names) of the joined relation."""
    left: tuple[tuple[object, frozenset[str]], ...]
    """The same for each relation of the left side that holds bare key columns."""


class Cardinality:
    """Decides the "one" side of joins, with memoized per-relation answers."""

    def __init__(
        self,
        nodes: Mapping[str, Node],
        relations: RelationLookup,
        parsed: Mapping[str, ParsedModel],
        dialect: str,
        *,
        tests: TestIndex | None = None,
        config: TripwireConfig | None = None,
        profiler: Profiler | None = None,
    ) -> None:
        self.nodes = nodes
        self.relations = relations
        self.parsed = parsed
        self.dialect = dialect
        self.tests = tests or TestIndex(dialect=dialect)
        self.config = config or TripwireConfig()
        self.profiler = profiler
        self._node_cache: dict[tuple[str, frozenset[str]], Evidence | None] = {}
        self._roots: dict[str, Scope | None] = {}

    @classmethod
    def from_artifacts(
        cls,
        artifacts: Artifacts,
        parsed: Iterable[ParsedModel],
        *,
        config: TripwireConfig | None = None,
        profiler: Profiler | None = None,
    ) -> Cardinality:
        return cls(
            artifacts.nodes,
            artifacts.relations,
            {m.node.unique_id: m for m in parsed},
            artifacts.dialect,
            tests=artifacts.tests,
            config=config,
            profiler=profiler,
        )

    # ------------------------------------------------------------------------- joins

    def one_side(self, join: exp.Join, scope: Scope, owner: Node) -> JoinCardinality | None:
        """Cardinality of `join`, which is in `scope` of the model `owner`.

        Returns None when the join has no equality between columns of two relations.
        """
        inputs = _join_inputs(join, scope)
        if inputs is None:
            return None
        right = self._side(*inputs.right, owner) if inputs.right else SideCardinality()
        left = SideCardinality()
        for source, names in inputs.left:
            result = self._side(source, names, owner)
            if result.one:
                left = result
                break
            if left == SideCardinality():
                left = result

        side: Side = (
            "both"
            if left.one and right.one
            else "left"
            if left.one
            else "right"
            if right.one
            else "none"
        )
        return JoinCardinality(side, left, right, inputs.left_keys, inputs.right_keys)

    def prefetch(self, joins: Iterable[tuple[exp.Join, Scope]], owner: Node) -> None:
        """Profile every join side of one model in one query (see `Profiler.prefetch`)."""
        if self.profiler is None:
            return
        targets: list[ProfileTarget] = []
        root: exp.Expr | None = None
        for join, scope in joins:
            root = join.root()
            inputs = _join_inputs(join, scope)
            if inputs is None:
                continue
            for source, names in (*inputs.left, *((inputs.right,) if inputs.right else ())):
                target = self._target(source, names, owner)
                if target is not None:
                    targets.append(target)
        if targets and root is not None:
            self.profiler.prefetch(targets, _root_ctes(root))

    # ------------------------------------------------------------------------ sides

    def _side(self, source: object, keys: frozenset[str], owner: Node) -> SideCardinality:
        target = self._target(source, keys, owner) if self.profiler else None
        counts = self.profiler.counts(target) if self.profiler and target else None
        fallback = self._source_unique(source, keys, owner, 0)
        ratio = counts.dup_ratio if counts is not None else None
        if ratio is None:
            return SideCardinality(evidence=fallback)
        if ratio <= self.config.almost_unique_max_dup_ratio + _EPSILON:
            node, relation = self._measured(source, owner)
            evidence = Evidence(
                "profile", node, tuple(sorted(keys)), f"dup_ratio {ratio:.2%}", relation
            )
            return SideCardinality(evidence=evidence, dup_ratio=ratio)
        return SideCardinality(dup_ratio=ratio, contradicted=fallback)

    def _target(self, source: object, keys: frozenset[str], owner: Node) -> ProfileTarget | None:
        """The profile target for a scope source, or None when it cannot be profiled."""
        if not keys:
            return None
        sorted_keys = tuple(sorted(keys))
        if isinstance(source, exp.Table):
            if not source.name or source.args.get("joins"):
                return None
            return ProfileTarget(source, sorted_keys, label=source.sql(dialect=self.dialect))
        if not isinstance(source, Scope):
            return None
        query = source.expression
        root_with = query.root().args.get("with_")
        if source.is_cte and isinstance(query.parent, exp.CTE):
            cte = query.parent
            if isinstance(cte.parent, exp.With) and cte.parent.args.get("recursive"):
                return None
            visible, levels = _visible_ctes(cte)
            relation = exp.Table(this=cte.args["alias"].this.copy())
            return ProfileTarget(
                relation,
                sorted_keys,
                (*visible, cte),
                shares_root_with=cte.parent is root_with and all(w is root_with for w in levels),
                label=f"{owner.name}.{cte.alias}",
            )
        if source.is_derived_table and isinstance(query, exp.Query):
            visible, levels = _visible_ctes(query)
            return ProfileTarget(
                query,
                sorted_keys,
                tuple(visible),
                shares_root_with=all(w is root_with for w in levels),
                label=f"{owner.name} subquery",
            )
        return None

    def _measured(self, source: object, owner: Node) -> tuple[str, str]:
        """(node id, relation label) of what a profile measured."""
        if isinstance(source, exp.Table):
            node_id = self.relations.resolve_table(source, owner.depends_on)
            return (node_id, "") if node_id else (owner.unique_id, source.name)
        if isinstance(source, Scope) and isinstance(source.expression.parent, exp.CTE):
            return owner.unique_id, f"{owner.name}.{source.expression.parent.alias}"
        return owner.unique_id, f"{owner.name} subquery"

    # --------------------------------------------------------------------- relations

    def node_unique(self, node_id: str, keys: frozenset[str], depth: int = 0) -> Evidence | None:
        """Fallback evidence that `node_id` is unique on a subset of `keys` (normalized)."""
        cache_key = (node_id, keys)
        if cache_key in self._node_cache:
            return self._node_cache[cache_key]
        self._node_cache[cache_key] = None  # cycle guard
        result = self._node_unique(node_id, keys, depth)
        self._node_cache[cache_key] = result
        return result

    def _node_unique(self, node_id: str, keys: frozenset[str], depth: int) -> Evidence | None:
        node = self.nodes.get(node_id)
        if node is None or depth > _MAX_DEPTH:
            return None
        for key in self.tests.unique_keys(node_id, self.config.uniqueness_tests):
            if key.columns <= keys:
                return Evidence("fallback_tested", node_id, tuple(sorted(key.columns)), key.source)
        # Snapshots keep several versions per key, so their SQL shape says nothing.
        if node.resource_type == "model":
            root = self._root(node_id)
            if root is not None:
                return self._scope_unique(root, keys, node, depth + 1)
        return None

    def _root(self, node_id: str) -> Scope | None:
        if node_id not in self._roots:
            parsed = self.parsed.get(node_id)
            self._roots[node_id] = build_scope(parsed.tree) if parsed else None
        return self._roots[node_id]

    def _source_unique(
        self, source: object, keys: frozenset[str], owner: Node, depth: int
    ) -> Evidence | None:
        if depth > _MAX_DEPTH or not keys:
            return None
        if isinstance(source, exp.Table):
            node_id = self.relations.resolve_table(source, owner.depends_on)
            return self.node_unique(node_id, keys, depth + 1) if node_id else None
        if isinstance(source, Scope):
            return self._scope_unique(source, keys, owner, depth + 1)
        return None

    # --------------------------------------------------------------------- SQL shape

    def _scope_unique(
        self, scope: Scope, keys: frozenset[str], owner: Node, depth: int
    ) -> Evidence | None:
        query = scope.expression
        if isinstance(query, exp.Union) and query.args.get("distinct"):
            names = _output_names(query)
            if names and frozenset(names) <= keys:
                return Evidence("fallback_sql_shape", owner.unique_id, tuple(names), "union")
            return None
        if not isinstance(query, exp.Select):
            return None
        shape = _select_shape(query, keys)
        if shape:
            return Evidence("fallback_sql_shape", owner.unique_id, shape[0], shape[1])
        through = _pass_through(scope, query, keys)
        if through is None:
            return None
        inner, inner_keys, row_number_key = through
        if row_number_key is not None:
            return Evidence("fallback_sql_shape", owner.unique_id, row_number_key, "row_number = 1")
        return self._source_unique(inner, inner_keys, owner, depth)


def _join_inputs(join: exp.Join, scope: Scope) -> _JoinInputs | None:
    """The key columns of `join` and the scope sources that hold its bare keys."""
    right_alias = join.alias_or_name
    left_keys: list[exp.Column] = []
    right_keys: list[exp.Column] = []
    for eq in join_equalities(join, null_safe=True):
        sides = join_key_sides(join, eq)
        if sides is None:
            continue
        left_keys.extend(sides[0].find_all(exp.Column))
        right_keys.extend(sides[1].find_all(exp.Column))
    if not left_keys or not right_keys:
        return None

    # Only bare columns can carry uniqueness: UPPER(id) may map two ids to one value.
    def bare(operands: list[exp.Column]) -> list[exp.Column]:
        return [c for c in operands if isinstance(unparen(_top_operand(c)), exp.Column)]

    right: tuple[object, frozenset[str]] | None = None
    right_names = frozenset(c.name for c in bare(right_keys) if c.table == right_alias)
    if right_names and right_alias in scope.sources:
        right = (scope.sources[right_alias], right_names)

    by_alias: dict[str, set[str]] = {}
    for column in bare(left_keys):
        if column.table != right_alias:
            by_alias.setdefault(column.table, set()).add(column.name)
    left = tuple(
        (scope.sources[alias], frozenset(names))
        for alias, names in sorted(by_alias.items())
        if alias in scope.sources
    )
    return _JoinInputs(tuple(left_keys), tuple(right_keys), right, left)


def _root_ctes(root: exp.Expr) -> list[exp.CTE]:
    with_ = root.args.get("with_")
    return list(with_.expressions) if isinstance(with_, exp.With) else []


def _visible_ctes(node: exp.Expr) -> tuple[list[exp.CTE], list[exp.With]]:
    """CTEs that `node` can reference, outermost first, and the WITH clauses they come from.

    For a CTE, these are the CTEs defined before it; for any other node, every CTE of each
    enclosing `WITH`.
    """
    levels: list[tuple[exp.With, list[exp.CTE]]] = []
    child: exp.Expr = node
    parent = node.parent
    while parent is not None:
        if isinstance(parent, exp.With) and isinstance(child, exp.CTE):
            before = []
            for cte in parent.expressions:
                if cte is child:
                    break
                before.append(cte)
            levels.append((parent, before))
        elif isinstance(parent, exp.Query):
            with_ = parent.args.get("with_")
            if isinstance(with_, exp.With) and child is not with_:
                levels.append((with_, list(with_.expressions)))
        child, parent = parent, parent.parent
    levels.reverse()
    ctes = [cte for _, group in levels for cte in group]
    return ctes, [w for w, group in levels if group]


def _top_operand(column: exp.Column) -> exp.Expr:
    """The operand of the join equality that holds `column`."""
    node: exp.Expr = column
    while node.parent is not None and not isinstance(node.parent, exp.EQ | exp.NullSafeEQ):
        node = node.parent
    return node


def _output_names(query: exp.Query) -> list[str]:
    while isinstance(query, exp.SetOperation):
        left = query.this
        if not isinstance(left, exp.Query):
            return []
        query = left
    return list(query.named_selects) if isinstance(query, exp.Select) else []


def _output_of(select: exp.Select, expression: exp.Expr) -> str | None:
    """Name of the projection that outputs exactly `expression`."""
    for projection in select.selects:
        if projection.unalias() == expression:
            return projection.alias_or_name
    return None


def _outputs_of(select: exp.Select, expressions: Sequence[exp.Expr]) -> tuple[str, ...] | None:
    names: list[str] = []
    for expression in expressions:
        name = _output_of(select, expression)
        if name is None:
            return None
        names.append(name)
    return tuple(sorted(set(names)))


def _select_shape(select: exp.Select, keys: frozenset[str]) -> tuple[tuple[str, ...], str] | None:
    """(unique output columns, shape) when the select's own shape makes it unique on keys."""
    distinct = select.args.get("distinct")
    if isinstance(distinct, exp.Distinct):
        on = distinct.args.get("on")
        if isinstance(on, exp.Expr):
            names = _outputs_of(select, on.expressions if isinstance(on, exp.Tuple) else [on])
            if names is not None and frozenset(names) <= keys:
                return names, "distinct on"
        else:
            # A constant column does not change which rows are distinct.
            names = tuple(
                sorted(
                    p.alias_or_name
                    for p in select.selects
                    if not isinstance(unparen(p.unalias()), exp.Literal | exp.Null)
                )
            )
            if names and frozenset(names) <= keys:
                return names, "distinct"

    group = select.args.get("group")
    if isinstance(group, exp.Group) and not any(
        group.args.get(k) for k in ("rollup", "cube", "grouping_sets")
    ):
        names = _outputs_of(select, group.expressions)
        if names is not None and group.expressions and frozenset(names) <= keys:
            return names, "group by"

    qualify = select.args.get("qualify")
    if isinstance(qualify, exp.Qualify):
        for predicate in conjuncts(qualify.this):
            window = _row_number_eq_one(predicate, select)
            if window is None:
                continue
            names = _outputs_of(select, window.args.get("partition_by") or [])
            if names is not None and frozenset(names) <= keys:
                return names, "qualify row_number"
    return None


def _row_number_window(node: exp.Expr, select: exp.Select | None) -> exp.Window | None:
    node = unparen(node)
    if isinstance(node, exp.Column) and select is not None:
        for projection in select.selects:
            if projection.alias_or_name == node.name:
                node = projection.unalias()
                break
    if (
        isinstance(node, exp.Window)
        and isinstance(node.this, exp.RowNumber)
        and node.args.get("partition_by")
    ):
        return node
    return None


def _is_one(node: exp.Expr, below: int) -> bool:
    node = unparen(node)
    return isinstance(node, exp.Literal) and not node.is_string and node.this == str(below)


def _row_number_eq_one(predicate: exp.Expr, select: exp.Select | None) -> exp.Window | None:
    """The ROW_NUMBER window of `rn = 1`, `rn <= 1` or `rn < 2`, else None."""
    if isinstance(predicate, exp.EQ | exp.LTE):
        limit = 1
    elif isinstance(predicate, exp.LT):
        limit = 2
    else:
        return None
    left, right = predicate.this, predicate.expression
    if _is_one(right, limit):
        return _row_number_window(left, select)
    if isinstance(predicate, exp.EQ) and _is_one(left, limit):
        return _row_number_window(right, select)
    return None


def _pass_through(
    scope: Scope, select: exp.Select, keys: frozenset[str]
) -> tuple[object, frozenset[str], tuple[str, ...] | None] | None:
    """For a select that only projects and filters one input, map `keys` into the input.

    Returns (input source, input key names, None), or (input, keys, unique outputs) when the
    filter is `WHERE rn = 1` over a ROW_NUMBER computed in the input.
    """
    if any(select.args.get(k) for k in ("joins", "group", "distinct", "qualify", "laterals")):
        return None
    from_ = select.args.get("from_")
    if not isinstance(from_, exp.From):
        return None
    alias = from_.this.alias_or_name
    source = scope.sources.get(alias)
    if source is None:
        return None

    # WHERE rn = 1 over `row_number() over (partition by k …) as rn` computed in the input.
    where = select.args.get("where")
    if isinstance(where, exp.Where) and isinstance(source, Scope):
        inner = source.expression
        if isinstance(inner, exp.Select):
            for predicate in conjuncts(where.this):
                window = _row_number_eq_one(predicate, inner)
                if window is None:
                    continue
                inner_names = _outputs_of(inner, window.args.get("partition_by") or [])
                if inner_names is None:
                    continue
                outer = _rename_outputs(select, alias, inner_names)
                if outer is not None and frozenset(outer) <= keys:
                    return source, keys, outer

    mapped: set[str] = set()
    for projection in select.selects:
        name = projection.alias_or_name
        if name not in keys:
            continue
        column = projection.unalias()
        if not isinstance(column, exp.Column) or column.table != alias:
            return None
        mapped.add(column.name)
    if len(mapped) == 0 or not _all_keys_projected(select, keys):
        return None
    return source, frozenset(mapped), None


def _all_keys_projected(select: exp.Select, keys: frozenset[str]) -> bool:
    return keys <= set(select.named_selects)


def _rename_outputs(
    select: exp.Select, alias: str, inner_names: Sequence[str]
) -> tuple[str, ...] | None:
    """Outer output names of the inner columns `inner_names` (bare pass-through only)."""
    out: list[str] = []
    for inner_name in inner_names:
        for projection in select.selects:
            column = projection.unalias()
            if (
                isinstance(column, exp.Column)
                and column.table == alias
                and column.name == inner_name
            ):
                out.append(projection.alias_or_name)
                break
        else:
            return None
    return tuple(sorted(out))
