"""Helpers shared by the rules: NULL guards, operand columns, snippets."""

from __future__ import annotations

from collections.abc import Iterator

from sqlglot import exp

from tripwire.rules.base import Finding, FindingColumn, ModelContext, is_null_preserving

# Functions whose result is not NULL when an argument is NULL (they substitute a value).
_GUARD_FUNCTIONS: tuple[type[exp.Expr], ...] = (exp.Coalesce,)  # IFNULL and NVL parse to this
_GUARD_ANONYMOUS = frozenset({"zeroifnull", "nvl", "ifnull", "nvl2"})

# The upward search for a guard stops at these: they end the expression a column is part of.
_BOUNDARIES: tuple[type[exp.Expr], ...] = (
    exp.Where,
    exp.Having,
    exp.Qualify,
    exp.Join,
    exp.Alias,
    exp.Query,
    exp.Subquery,
)

_ARITHMETIC: tuple[type[exp.Expr], ...] = (exp.Mul, exp.Div, exp.IntDiv, exp.Mod, exp.Neg)
_ADD_SUB: tuple[type[exp.Expr], ...] = (exp.Add, exp.Sub)


def same_column(a: exp.Column, b: exp.Column) -> bool:
    return a.name == b.name and a.table == b.table


def unparen(node: exp.Expr) -> exp.Expr:
    while isinstance(node, exp.Paren):
        node = node.this
    return node


def is_null_check(node: exp.Expr, column: exp.Column) -> bool:
    """`node` is `column IS NULL` or `column IS NOT NULL` (NULL-preserving wrappers allowed)."""
    node = unparen(node)
    if isinstance(node, exp.Not):
        node = unparen(node.this)
    if not isinstance(node, exp.Is) or not isinstance(node.expression, exp.Null):
        return False
    return any(same_column(c, column) for c in null_propagating_columns(node.this))


def has_is_null(node: exp.Expr, column: exp.Column) -> bool:
    """`node` contains a positive `column IS NULL` (not under NOT)."""
    for is_ in node.find_all(exp.Is):
        if not isinstance(is_.expression, exp.Null):
            continue
        if isinstance(unparen_parent(is_), exp.Not):
            continue
        if any(same_column(c, column) for c in null_propagating_columns(is_.this)):
            return True
    return False


def unparen_parent(node: exp.Expr) -> exp.Expr | None:
    parent = node.parent
    while isinstance(parent, exp.Paren):
        parent = parent.parent
    return parent


def _is_guard_function(node: exp.Expr, column: exp.Column) -> bool:
    if isinstance(node, _GUARD_FUNCTIONS):
        return True
    if isinstance(node, exp.Anonymous) and node.name.lower() in _GUARD_ANONYMOUS:
        return True
    # IFF(col IS NULL, '', col), CASE WHEN col IS NULL THEN ... ELSE col END
    if isinstance(node, exp.If):
        return is_null_check(node.this, column)
    if isinstance(node, exp.Case):
        return any(is_null_check(when.this, column) for when in node.args.get("ifs") or [])
    return False


def is_null_guarded(column: exp.Column, anchor: exp.Expr | None = None) -> bool:
    """True when NULL in `column` is handled where it is used.

    Guards are:
    - a `COALESCE`, `IFNULL`, `NVL`, `ZEROIFNULL`, `IFF(col IS NULL, …)` or
      `CASE WHEN col IS NULL …` between the column and `anchor` (the matched pattern node);
      without an anchor, anywhere up to the end of the expression;
    - a sibling `OR col IS NULL` anywhere up to the end of the clause.
    """
    node: exp.Expr = column
    parent = column.parent
    below_anchor = anchor is not None
    while parent is not None:
        if parent is anchor:
            below_anchor = False
        elif (below_anchor or anchor is None) and _is_guard_function(parent, column):
            return True
        if isinstance(parent, exp.Or):
            other = parent.expression if node is parent.this else parent.this
            if isinstance(other, exp.Expr) and has_is_null(other, column):
                return True
        if isinstance(parent, _BOUNDARIES):
            return False
        node, parent = parent, parent.parent
    return False


def null_propagating_columns(node: exp.Expr, *, through_add_sub: bool = True) -> list[exp.Column]:
    """Columns whose NULL makes `node` NULL, found without crossing a non-NULL-preserving node.

    Descends through parentheses, plain CAST, the NULL-preserving allowlist, arithmetic and
    `||`. With `through_add_sub=False`, nested `+` / `-` are skipped (rules 21 and 22 report
    them at their own node).
    """
    descend = (*_ARITHMETIC, exp.DPipe, *(_ADD_SUB if through_add_sub else ()))
    out: list[exp.Column] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, exp.Column):
            out.append(current)
        elif isinstance(current, exp.Paren):
            stack.append(current.this)
        elif is_null_preserving(current):
            first = current.expressions[0] if isinstance(current, exp.Anonymous) else current.this
            if isinstance(first, exp.Expr):
                stack.append(first)
        elif isinstance(current, descend):
            stack.extend(_operands(current))
    out.reverse()
    return out


def _operands(node: exp.Expr) -> list[exp.Expr]:
    return [a for a in (node.this, node.args.get("expression")) if isinstance(a, exp.Expr)]


def unguarded(columns: list[exp.Column], anchor: exp.Expr | None) -> list[exp.Column]:
    return [c for c in columns if not is_null_guarded(c, anchor)]


def conjuncts(node: exp.Expr) -> Iterator[exp.Expr]:
    node = unparen(node)
    if isinstance(node, exp.And):
        yield from conjuncts(node.this)
        yield from conjuncts(node.expression)
    else:
        yield node


def walk_in_select(node: exp.Expr) -> Iterator[exp.Expr]:
    """Walk `node` without entering nested subqueries."""
    for child in node.walk(prune=lambda n: n is not node and isinstance(n, exp.Query)):
        if child is node or not isinstance(child, exp.Query):
            yield child


def is_literal(node: exp.Expr) -> bool:
    node = unparen(node)
    if isinstance(node, exp.Neg):
        node = unparen(node.this)
    if isinstance(node, exp.Cast):
        node = unparen(node.this)
    return isinstance(node, exp.Literal | exp.Boolean)


def _unquoted(node: exp.Expr) -> exp.Expr:
    def fix(n: exp.Expr) -> exp.Expr:
        if isinstance(n, exp.Identifier) and n.quoted:
            return exp.Identifier(this=n.this, quoted=False)
        return n

    return node.copy().transform(fix)


def render(node: exp.Expr, dialect: str) -> str:
    return _unquoted(node).sql(dialect=dialect, comments=False)


def normalized_expression(node: exp.Expr, dialect: str) -> str:
    """Normalized SQL of `node` (no quotes, no comments, lower case), for deduplication.

    Table qualifiers are kept: after `qualify()` an unaliased table is qualified by its own
    name, so the same expression repeated in several CTEs over one table compares equal.
    """
    return _unquoted(node).sql(dialect=dialect, normalize=True, comments=False).lower()


def make_finding(
    ctx: ModelContext,
    case: int,
    node: exp.Expr,
    columns: list[FindingColumn],
    *,
    snippet: str | None = None,
    note: str = "",
) -> Finding:
    return Finding(
        case=case,
        model=ctx.unique_id,
        snippet=snippet if snippet is not None else render(node, ctx.dialect),
        columns=tuple(columns),
        expression=normalized_expression(node, ctx.dialect),
        note=note,
    )


def join_key_sides(join: exp.Join, predicate: exp.Expr) -> tuple[exp.Expr, exp.Expr] | None:
    """For an equality in a join's ON, return (left operand, right operand).

    The right operand is the one that reads the joined relation (`join.this`). Returns None when
    the two operands do not read two different relations.
    """
    left, right = predicate.this, predicate.args.get("expression")
    if not isinstance(left, exp.Expr) or not isinstance(right, exp.Expr):
        return None
    left_tables = {c.table for c in left.find_all(exp.Column)}
    right_tables = {c.table for c in right.find_all(exp.Column)}
    if not left_tables or not right_tables or left_tables & right_tables:
        return None
    joined = join.alias_or_name
    if joined in left_tables and joined not in right_tables:
        return right, left
    return left, right


def join_equalities(join: exp.Join, *, null_safe: bool) -> list[exp.Expr]:
    """Equality predicates in a join's ON condition, outside subqueries.

    `null_safe=True` also returns `IS NOT DISTINCT FROM`.
    """
    on = join.args.get("on")
    if not isinstance(on, exp.Expr):
        return []
    types: tuple[type[exp.Expr], ...] = (exp.EQ, exp.NullSafeEQ) if null_safe else (exp.EQ,)
    return [n for n in walk_in_select(on) if isinstance(n, types)]
