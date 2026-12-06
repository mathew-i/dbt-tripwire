"""Case 2: duplicate keys on the "one" side of a join. Fan-out multiplies rows and sums.

Only the "one" side's key is reported (see `tripwire.cardinality`). A join where neither side
is "one" is many-to-many: it is not reported and is counted as `many_to_many` in the summary.
All join sides of a model are profiled in one query before the joins are decided.
"""

from __future__ import annotations

from dataclasses import replace

from sqlglot import exp
from sqlglot.optimizer.scope import Scope

from tripwire.cardinality import Evidence, JoinCardinality, SideCardinality
from tripwire.rules.base import Finding, FindingColumn, ModelContext
from tripwire.rules.helpers import make_finding


def _side_note(name: str, side: SideCardinality) -> str:
    parts: list[str] = []
    if side.evidence is not None:
        parts.append(side.evidence.describe())
        if not side.profiled:
            parts.append("not profiled")
    elif side.dup_ratio is not None:
        parts.append(f"many: dup_ratio {side.dup_ratio:.2%}")
    if side.contradicted is not None:
        parts.append(f"{side.contradicted.describe()} contradicted by data")
    return f"{name} " + ", ".join(parts) if parts else ""


def note_for(result: JoinCardinality) -> str:
    notes = [_side_note("left", result.left), _side_note("right", result.right)]
    return "; ".join(n for n in notes if n)


class JoinFanout:
    case = 2

    def detect(self, ctx: ModelContext) -> list[Finding]:
        if ctx.cardinality is None:
            return []
        joins: list[tuple[exp.Join, Scope]] = []
        for join in ctx.tree.find_all(exp.Join):
            select = join.parent
            scope = ctx.scope_of(select) if isinstance(select, exp.Select) else None
            if scope is not None:
                joins.append((join, scope))
        ctx.cardinality.prefetch(joins, ctx.model.node)

        findings: list[Finding] = []
        for join, scope in joins:
            result = ctx.cardinality.one_side(join, scope, ctx.model.node)
            if result is None:
                continue
            if result.side == "none":
                ctx.stats["many_to_many"] += 1
                continue
            ctx.stats["one_side"] += 1
            columns: list[FindingColumn] = []
            evidence: list[tuple[str, Evidence, bool]] = []
            for name, side, side_keys in (
                ("left", result.left, result.left_keys),
                ("right", result.right, result.right_keys),
            ):
                if side.evidence is not None:
                    columns.extend(
                        ctx.finding_columns(side_keys, "one_side_key", mode="grain", group=name)
                    )
                    evidence.append((name, side.evidence, side.profiled))
            kinds = (
                evidence[0][1].kind
                if len(evidence) == 1
                else " ".join(f"{name}:{ev.kind}" for name, ev, _ in evidence)
            )
            profiled = all(p for _, _, p in evidence)
            if not profiled:
                ctx.stats["not_profiled"] += 1
            finding = make_finding(
                ctx,
                self.case,
                join.args["on"],
                columns,
                note=note_for(result),
            )
            findings.append(
                replace(
                    finding,
                    one_side=result.side,
                    evidence=kinds,
                    left_dup_ratio=result.left.dup_ratio,
                    right_dup_ratio=result.right.dup_ratio,
                    profiled=profiled,
                )
            )
        return findings
