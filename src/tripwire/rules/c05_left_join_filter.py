"""Case 5: LEFT JOIN with a filter on the right table in WHERE. It becomes an INNER JOIN."""

from __future__ import annotations

from dataclasses import replace

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import (
    conjuncts,
    is_null_guarded,
    join_equalities,
    join_key_sides,
    make_finding,
    null_propagating_columns,
    render,
    unparen_parent,
    walk_in_select,
)
from tripwire.sqlutil import is_null_preserving


def _is_anti_join_check(column: exp.Column) -> bool:
    """`column IS NULL` (the anti-join pattern). `IS NOT NULL` still filters."""
    node: exp.Expr = column
    parent = node.parent
    while isinstance(parent, exp.Paren) or (parent is not None and is_null_preserving(parent)):
        node, parent = parent, parent.parent
    if not isinstance(parent, exp.Is) or parent.this is not node:
        return False
    if not isinstance(parent.expression, exp.Null):
        return False
    return not isinstance(unparen_parent(parent), exp.Not)


class LeftJoinRightFilter:
    case = 5

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for select in ctx.tree.find_all(exp.Select):
            where = select.args.get("where")
            if not isinstance(where, exp.Where):
                continue
            for join in select.args.get("joins") or []:
                if join.side != "LEFT":
                    continue
                right = join.alias_or_name
                keys: list[exp.Column] = []
                right_keys: list[exp.Column] = []
                for eq in join_equalities(join, null_safe=True):
                    sides = join_key_sides(join, eq)
                    if sides is not None:
                        keys.extend(null_propagating_columns(sides[0]))
                        right_keys.extend(null_propagating_columns(sides[1]))
                for predicate in conjuncts(where.this):
                    filtered = [
                        c
                        for c in walk_in_select(predicate)
                        if isinstance(c, exp.Column)
                        and c.table == right
                        and not _is_anti_join_check(c)
                        and not is_null_guarded(c)
                    ]
                    if not filtered:
                        continue
                    columns = ctx.finding_columns(keys, "join_key_left") + ctx.finding_columns(
                        filtered, "filtered_right", outer_join_stop=False
                    )
                    snippet = "WHERE " + render(predicate, ctx.dialect)
                    finding = make_finding(ctx, self.case, predicate, columns, snippet=snippet)
                    # The right key is not reported; coverage looks for a `relationships`
                    # test from the left key to it (Phase 6).
                    related = ctx.finding_columns(
                        right_keys, "join_key_right", outer_join_stop=False
                    )
                    findings.append(replace(finding, related=tuple(related)))
        return findings
