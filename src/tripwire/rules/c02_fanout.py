"""Case 2: duplicate keys on the "one" side of a join. Fan-out multiplies rows and sums.

Stub until Phase 3 decides which side is the "one" side: every equi-join reports the key
columns of both sides.
"""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import join_equalities, join_key_sides, make_finding

STUB_NOTE = "one side not decided yet; both sides reported"


class JoinFanout:
    case = 2

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for join in ctx.tree.find_all(exp.Join):
            left: list[exp.Column] = []
            right: list[exp.Column] = []
            for eq in join_equalities(join, null_safe=True):
                sides = join_key_sides(join, eq)
                if sides is None:
                    continue
                left.extend(sides[0].find_all(exp.Column))
                right.extend(sides[1].find_all(exp.Column))
            if not left or not right:
                continue
            on = join.args["on"]
            columns = ctx.finding_columns(left, "one_side_key") + ctx.finding_columns(
                right, "one_side_key"
            )
            findings.append(make_finding(ctx, self.case, on, columns, note=STUB_NOTE))
        return findings
