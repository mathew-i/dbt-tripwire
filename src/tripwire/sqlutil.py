"""Small helpers over sqlglot trees, shared by rules and cardinality analysis."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator

from sqlglot import exp
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.scope import Scope

from tripwire.config import DEFAULT_NULL_PRESERVING_FUNCTIONS

DEFAULT_NULL_PRESERVING = frozenset(DEFAULT_NULL_PRESERVING_FUNCTIONS)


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


def function_names(node: exp.Expr) -> frozenset[str]:
    """Lower-case SQL names of a function node (`substr` and `substring` for SUBSTR).

    Plain CAST (also `::`) is `cast`; TRY_CAST is `try_cast`. Not a function: empty.
    """
    if type(node) is exp.Cast:
        return frozenset({"cast"})
    if isinstance(node, exp.TryCast):
        return frozenset({"try_cast"})
    if isinstance(node, exp.Anonymous):
        return frozenset({node.name.lower()})
    if isinstance(node, exp.Func):
        return frozenset({node.key, *(n.lower() for n in node.sql_names())})
    return frozenset()


def is_null_preserving(
    node: exp.Expr, allowlist: Collection[str] = DEFAULT_NULL_PRESERVING
) -> bool:
    """`node` is a function from `allowlist`: it returns NULL exactly when its first argument is.

    LTRIM / RTRIM parse to TRIM, so `ltrim` and `rtrim` in the allowlist also allow it.
    """
    names = function_names(node)
    if isinstance(node, exp.Trim):
        names = names | {"ltrim", "rtrim"}
    return bool(names) and not names.isdisjoint(allowlist)


def first_argument(node: exp.Expr) -> exp.Expr | None:
    """The argument a NULL-preserving function passes NULL through from."""
    arg = node.expressions[0] if isinstance(node, exp.Anonymous) and node.expressions else node.this
    return arg if isinstance(arg, exp.Expr) else None


def unwrap_null_preserving(
    node: exp.Expr, allowlist: Collection[str] = DEFAULT_NULL_PRESERVING
) -> exp.Expr:
    """Strip parentheses and NULL-preserving functions around an expression."""
    while isinstance(node, exp.Paren) or is_null_preserving(node, allowlist):
        inner = first_argument(node)
        if inner is None:
            return node
        node = inner
    return node


def leaf_scopes(scope: Scope) -> Iterable[Scope]:
    """The SELECT branches of a scope: itself, or every branch of a UNION / INTERSECT."""
    if scope.set_operation_scopes:
        for child in scope.set_operation_scopes:
            yield from leaf_scopes(child)
    else:
        yield scope


def _unquoted(node: exp.Expr) -> exp.Expr:
    def fix(n: exp.Expr) -> exp.Expr:
        if isinstance(n, exp.Identifier) and n.quoted:
            return exp.Identifier(this=n.this, quoted=False)
        return n

    return node.copy().transform(fix)


def render(node: exp.Expr, dialect: str) -> str:
    """SQL of `node` for reports: no identifier quotes, no comments."""
    return _unquoted(node).sql(dialect=dialect, comments=False)


def normalized_expression(node: exp.Expr, dialect: str) -> str:
    """Normalized SQL of `node` (no quotes, no comments, lower case), for deduplication.

    Table qualifiers are kept: after `qualify()` an unaliased table is qualified by its own
    name, so the same expression repeated in several CTEs over one table compares equal.
    """
    return _unquoted(node).sql(dialect=dialect, normalize=True, comments=False).lower()
