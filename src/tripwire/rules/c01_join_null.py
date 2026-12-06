"""Case 1: NULL in a join key. Rows with NULL keys never match."""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import (
    join_equalities,
    join_key_sides,
    make_finding,
    null_propagating_columns,
    unguarded,
)


class JoinNullKey:
    case = 1

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for join in ctx.tree.find_all(exp.Join):
            # IS NOT DISTINCT FROM matches NULLs, so only plain `=` counts.
            for eq in join_equalities(join, null_safe=False):
                sides = join_key_sides(join, eq)
                if sides is None:
                    continue
                left = unguarded(null_propagating_columns(sides[0]), eq)
                right = unguarded(null_propagating_columns(sides[1]), eq)
                if not left and not right:
                    continue
                columns = ctx.finding_columns(left, "key_left") + ctx.finding_columns(
                    right, "key_right"
                )
                findings.append(make_finding(ctx, self.case, eq, columns))
        return findings
