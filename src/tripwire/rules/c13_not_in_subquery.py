"""Case 13: NOT IN (subquery) where the subquery can return NULL. The result is empty.

Matched in both shapes: `NOT x IN (SELECT …)` and `x <> ALL (SELECT …)`, which is what
`qualify()` produces in the Snowflake dialect.
"""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import (
    conjuncts,
    is_null_check,
    make_finding,
    null_propagating_columns,
    unguarded,
    unparen,
)


def _subquery(node: exp.Expr) -> exp.Query | None:
    """The subquery of `NOT x IN (subquery)` or `x <> ALL (subquery)`, else None."""
    if isinstance(node, exp.Not):
        inner = unparen(node.this)
        if isinstance(inner, exp.In):
            query = inner.args.get("query")
            if isinstance(query, exp.Expr):
                query = unparen(query)
                query = query.this if isinstance(query, exp.Subquery) else query
                return query if isinstance(query, exp.Query) else None
    if isinstance(node, exp.NEQ) and isinstance(node.expression, exp.All):
        query = unparen(node.expression.this)
        query = query.this if isinstance(query, exp.Subquery) else query
        return query if isinstance(query, exp.Query) else None
    return None


def _selects(query: exp.Query) -> list[exp.Select]:
    if isinstance(query, exp.SetOperation):
        return _selects(query.this) + _selects(query.expression)
    return [query] if isinstance(query, exp.Select) else []


def _filters_nulls(select: exp.Select, column: exp.Column) -> bool:
    where = select.args.get("where")
    if not isinstance(where, exp.Where):
        return False
    return any(isinstance(p, exp.Not) and is_null_check(p, column) for p in conjuncts(where.this))


class NotInSubquery:
    case = 13

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for node in ctx.tree.find_all(exp.Not, exp.NEQ):
            query = _subquery(node)
            if query is None:
                continue
            columns: list[exp.Column] = []
            for select in _selects(query):
                if not select.selects:
                    continue
                projection = select.selects[0].unalias()
                for column in unguarded(null_propagating_columns(projection), None):
                    if not _filters_nulls(select, column):
                        columns.append(column)
            if columns:
                findings.append(
                    make_finding(
                        ctx, self.case, node, ctx.finding_columns(columns, "subquery_column")
                    )
                )
        return findings
