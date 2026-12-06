"""Case 44: CONCAT / || with a nullable argument. The result is NULL.

`||` returns NULL on DuckDB and Snowflake. `CONCAT` and `CONCAT_WS` return NULL on Snowflake
but skip NULL arguments on DuckDB, so under `semantics: duckdb` they are not reported.
"""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import make_finding, null_propagating_columns, unguarded, unparen

DIALECT_NOTE = "DuckDB/Snowflake difference"


def _pipe_arguments(node: exp.Expr) -> list[exp.Expr]:
    node = unparen(node)
    if isinstance(node, exp.DPipe):
        return _pipe_arguments(node.this) + _pipe_arguments(node.expression)
    return [node]


def _is_outermost_pipe(node: exp.DPipe) -> bool:
    parent = node.parent
    while isinstance(parent, exp.Paren):
        parent = parent.parent
    return not isinstance(parent, exp.DPipe)


class ConcatNullable:
    case = 44

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for node in ctx.tree.find_all(exp.DPipe, exp.Concat, exp.ConcatWs):
            note = ""
            if isinstance(node, exp.DPipe):
                if not _is_outermost_pipe(node):
                    continue
                arguments = _pipe_arguments(node)
            else:
                if ctx.semantics == "duckdb":
                    continue
                arguments = list(node.expressions)
                note = DIALECT_NOTE
            columns: list[exp.Column] = []
            for argument in arguments:
                columns.extend(unguarded(null_propagating_columns(argument), node))
            if columns:
                findings.append(
                    make_finding(
                        ctx, self.case, node, ctx.finding_columns(columns, "arg"), note=note
                    )
                )
        return findings
