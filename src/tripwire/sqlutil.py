"""Small helpers over sqlglot trees, shared by rules and cardinality analysis."""

from __future__ import annotations

from collections.abc import Iterator

from sqlglot import exp
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers


def unparen(node: exp.Expr) -> exp.Expr:
    while isinstance(node, exp.Paren):
        node = node.this
    return node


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


def normalize_column(name: str, dialect: str) -> str:
    """Normalize a column name from yml or the manifest the way the dialect resolves it.

    Unquoted names are case-folded (lower on DuckDB, upper on Snowflake); quoted names keep
    their case. The result compares equal to `exp.Column.name` in a qualified tree.
    """
    try:
        identifier = exp.parse_identifier(name, dialect=dialect)
    except Exception:  # sqlglot raises several error types for odd names
        identifier = exp.to_identifier(name)
    normalized = normalize_identifiers(identifier, dialect=dialect)
    return normalized.name
