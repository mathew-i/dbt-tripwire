"""Case 17: `col <> 'X'` on a nullable column. Rows where col is NULL are dropped too."""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import (
    is_literal,
    make_finding,
    null_propagating_columns,
    unguarded,
    unparen,
)

_FILTER_CLAUSES: tuple[type[exp.Expr], ...] = (exp.Where, exp.Having, exp.Qualify, exp.Join)
_STOP: tuple[type[exp.Expr], ...] = (exp.Query, exp.Subquery, exp.Alias, exp.Window)


def _in_filter_clause(node: exp.Expr) -> bool:
    parent = node.parent
    while parent is not None:
        if isinstance(parent, _FILTER_CLAUSES):
            return True
        if isinstance(parent, _STOP):
            return False
        parent = parent.parent
    return False


def _non_literal(left: exp.Expr, right: exp.Expr) -> exp.Expr | None:
    """The operand compared against a literal, if exactly one side is a literal."""
    if is_literal(right) and not is_literal(left):
        return left
    if is_literal(left) and not is_literal(right):
        return right
    return None


def _column_side(node: exp.Expr) -> exp.Expr | None:
    """For a negated comparison against literals, the non-literal operand."""
    if isinstance(node, exp.NEQ):
        left, right = node.this, node.expression
        if isinstance(left, exp.All | exp.Any) or isinstance(right, exp.All | exp.Any):
            return None  # `x <> ALL (subquery)` is case 13
        return _non_literal(left, right)
    if isinstance(node, exp.Not):
        inner = unparen(node.this)
        if isinstance(inner, exp.EQ):
            return _non_literal(inner.this, inner.expression)
        if isinstance(inner, exp.In) and not inner.args.get("query"):
            values = inner.expressions
            target = inner.this
            if values and all(is_literal(v) for v in values) and isinstance(target, exp.Expr):
                return target
    return None


class NeqOnNullable:
    case = 17

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for node in ctx.tree.find_all(exp.NEQ, exp.Not):
            side = _column_side(node)
            if side is None or not _in_filter_clause(node):
                continue
            columns = unguarded(null_propagating_columns(side), node)
            if columns:
                findings.append(
                    make_finding(ctx, self.case, node, ctx.finding_columns(columns, "filtered"))
                )
        return findings
