"""Detection rules, one module per case.

Each rule looks at one qualified model tree and returns `Finding`s. `FindingColumn.relation` is
the node a column is read from inside the finding model; `FindingColumn.origins` is where the
upstream walk (`tripwire.lineage`) stops.
"""

from __future__ import annotations

import contextlib
from collections import Counter
from collections.abc import Iterable, Sequence

from sqlglot.errors import SqlglotError
from sqlglot.optimizer.annotate_types import annotate_types
from sqlglot.schema import MappingSchema

from tripwire.artifacts import RelationLookup
from tripwire.cardinality import Cardinality
from tripwire.config import Semantics
from tripwire.lineage import Lineage
from tripwire.parsing import ParsedModel
from tripwire.rules.base import Finding, FindingColumn, ModelContext, Rule
from tripwire.rules.c01_join_null import JoinNullKey
from tripwire.rules.c02_fanout import JoinFanout
from tripwire.rules.c05_left_join_filter import LeftJoinRightFilter
from tripwire.rules.c13_not_in_subquery import NotInSubquery
from tripwire.rules.c17_neq_nullable import NeqOnNullable
from tripwire.rules.c21_add_nullable import AddNullable
from tripwire.rules.c22_sub_nullable import SubNullable
from tripwire.rules.c44_concat_nullable import ConcatNullable
from tripwire.rules.c58_partition_nullable import PartitionNullable

ALL_RULES: tuple[Rule, ...] = (
    JoinNullKey(),
    JoinFanout(),
    LeftJoinRightFilter(),
    NotInSubquery(),
    NeqOnNullable(),
    AddNullable(),
    SubNullable(),
    ConcatNullable(),
    PartitionNullable(),
)

__all__ = [
    "ALL_RULES",
    "Finding",
    "FindingColumn",
    "ModelContext",
    "Rule",
    "Semantics",
    "dedupe",
    "detect_model",
    "detect_models",
]


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """Keep one finding per (model, case, expression, columns).

    Nested `||` and the same expression repeated in several CTEs are reported once.
    """
    seen: set[tuple[object, ...]] = set()
    out: list[Finding] = []
    for finding in findings:
        key = finding.dedupe_key()
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


def detect_model(
    model: ParsedModel,
    relations: RelationLookup,
    schema: MappingSchema,
    dialect: str,
    *,
    semantics: Semantics = "snowflake",
    rules: Sequence[Rule] = ALL_RULES,
    cardinality: Cardinality | None = None,
    lineage: Lineage | None = None,
    stats: Counter[str] | None = None,
) -> list[Finding]:
    """Run `rules` on one model.

    `cardinality` decides join sides for case 2; without it only the model's own SQL (its
    CTEs) is used as evidence. `lineage` traces finding columns upstream; without it the walk
    knows only this model and stops at the relations it reads. `stats` collects summary
    counters such as `many_to_many`.
    """
    if cardinality is None:
        cardinality = _default_cardinality([model], relations, dialect)
    if lineage is None:
        lineage = _default_lineage([model], relations, dialect)
    # Column types from the catalog; rules 21 and 22 skip non-numeric operands.
    with contextlib.suppress(SqlglotError):
        annotate_types(model.tree, schema=schema, dialect=dialect)
    ctx = ModelContext(
        model=model,
        relations=relations,
        dialect=dialect,
        semantics=semantics,
        cardinality=cardinality,
        lineage=lineage,
        stats=stats if stats is not None else Counter(),
    )
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(rule.detect(ctx))
    return dedupe(findings)


def detect_models(
    models: Iterable[ParsedModel],
    relations: RelationLookup,
    schema: MappingSchema,
    dialect: str,
    *,
    semantics: Semantics = "snowflake",
    rules: Sequence[Rule] = ALL_RULES,
    cardinality: Cardinality | None = None,
    lineage: Lineage | None = None,
    stats: Counter[str] | None = None,
) -> list[Finding]:
    models = list(models)
    if cardinality is None:
        cardinality = _default_cardinality(models, relations, dialect)
    if lineage is None:
        lineage = _default_lineage(models, relations, dialect)
    findings: list[Finding] = []
    for model in models:
        findings.extend(
            detect_model(
                model,
                relations,
                schema,
                dialect,
                semantics=semantics,
                rules=rules,
                cardinality=cardinality,
                lineage=lineage,
                stats=stats,
            )
        )
    return findings


def _default_cardinality(
    models: Sequence[ParsedModel], relations: RelationLookup, dialect: str
) -> Cardinality:
    return Cardinality(
        nodes={m.node.unique_id: m.node for m in models},
        relations=relations,
        parsed={m.node.unique_id: m for m in models},
        dialect=dialect,
    )


def _default_lineage(
    models: Sequence[ParsedModel], relations: RelationLookup, dialect: str
) -> Lineage:
    return Lineage(
        nodes={m.node.unique_id: m.node for m in models},
        relations=relations,
        parsed={m.node.unique_id: m for m in models},
        dialect=dialect,
    )
