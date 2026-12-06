"""Case 22: `a - b` with a nullable operand. The result is NULL."""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.c21_add_nullable import arithmetic_findings


class SubNullable:
    case = 22

    def detect(self, ctx: ModelContext) -> list[Finding]:
        return arithmetic_findings(ctx, self.case, exp.Sub)
