"""Case 58: PARTITION BY a nullable column. All NULLs form one partition."""

from __future__ import annotations

from sqlglot import exp

from tripwire.rules.base import Finding, ModelContext
from tripwire.rules.helpers import make_finding, null_propagating_columns, render, unguarded


class PartitionNullable:
    case = 58

    def detect(self, ctx: ModelContext) -> list[Finding]:
        findings: list[Finding] = []
        for window in ctx.tree.find_all(exp.Window):
            partition = window.args.get("partition_by") or []
            columns: list[exp.Column] = []
            for expression in partition:
                columns.extend(unguarded(null_propagating_columns(expression), window))
            if columns:
                snippet = "PARTITION BY " + ", ".join(render(e, ctx.dialect) for e in partition)
                findings.append(
                    make_finding(
                        ctx,
                        self.case,
                        window,
                        ctx.finding_columns(columns, "partition"),
                        snippet=snippet,
                    )
                )
        return findings
