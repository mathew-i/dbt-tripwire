"""Cases 21 and 22: `a + b` / `a - b` with a nullable operand. The result is NULL."""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import make_finding, null_propagating_columns, unguarded, unparen


def _is_numeric_or_unknown(column: exp.Column) -> bool:
    """Skip columns the catalog types as non-numeric (dates, strings)."""
    dtype = column.type
    if dtype is None or dtype.is_type(exp.DataType.Type.UNKNOWN):
        return True
    return dtype.is_type(*exp.DataType.NUMERIC_TYPES)


def arithmetic_findings(
    ctx: ModelContext, case: int, kind: type[exp.Add] | type[exp.Sub]
) -> list[Finding]:
    findings: list[Finding] = []
    for node in ctx.tree.find_all(kind):
        operands = [unparen(node.this), unparen(node.expression)]
        if any(isinstance(o, exp.Interval) for o in operands):
            continue  # date +/- interval
        columns: list[exp.Column] = []
        for operand in operands:
            if isinstance(operand, exp.Add | exp.Sub):
                continue  # reported at the nested node itself
            found = null_propagating_columns(operand, through_add_sub=False)
            columns.extend(c for c in unguarded(found, node) if _is_numeric_or_unknown(c))
        if columns:
            findings.append(make_finding(ctx, case, node, ctx.finding_columns(columns, "operand")))
    return findings


class AddNullable:
    case = 21

    def detect(self, ctx: ModelContext) -> list[Finding]:
        return arithmetic_findings(ctx, self.case, exp.Add)
