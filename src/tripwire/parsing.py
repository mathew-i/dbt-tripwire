"""Parse compiled model SQL into qualified sqlglot trees.

Every SQL node is parsed with `parse_one(compiled_code, read=dialect)`, its identifiers are
normalized for the dialect, and it is qualified against the catalog schema. After this every
column carries its table, `SELECT *` is expanded and every table carries catalog and db.

Nodes that cannot be analyzed (Python models, nodes without compiled SQL, syntax sqlglot does
not support, columns that do not resolve against the catalog) are collected in
`ParseResult.not_analyzable` instead of stopping the scan.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import cast

import sqlglot
from sqlglot import exp
from sqlglot.errors import OptimizeError, ParseError, SqlglotError
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import traverse_scope
from sqlglot.schema import MappingSchema

from tripwire.artifacts import Artifacts, Node, SchemaDict


@dataclass(frozen=True)
class ParsedModel:
    node: Node
    raw: exp.Expr
    """Tree as parsed, before qualification. Some rules need the original shape."""
    tree: exp.Expr
    """Normalized and qualified tree."""
    tables: tuple[exp.Table, ...]
    """Physical tables read by the model (CTE references excluded)."""


@dataclass(frozen=True)
class NotAnalyzable:
    node: Node
    reason: str


@dataclass
class ParseResult:
    parsed: list[ParsedModel] = field(default_factory=list)
    not_analyzable: list[NotAnalyzable] = field(default_factory=list)


def make_schema(schema: SchemaDict, dialect: str) -> MappingSchema:
    """Wrap the catalog schema dict, normalizing names the way the dialect does."""
    return MappingSchema(cast(dict[str, object], schema), dialect=dialect, normalize=True)


def physical_tables(tree: exp.Expr) -> list[exp.Table]:
    """Tables that point at a real relation, i.e. are not references to a CTE or subquery."""
    tables: list[exp.Table] = []
    seen: set[int] = set()
    for scope in traverse_scope(tree):
        for source in scope.sources.values():
            if isinstance(source, exp.Table) and id(source) not in seen:
                seen.add(id(source))
                tables.append(source)
    return tables


def parse_sql(sql: str, dialect: str) -> exp.Expr:
    """Parse exactly one statement. Raises `ParseError` otherwise."""
    statements = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    if len(statements) != 1:
        raise ParseError(f"expected one SQL statement, found {len(statements)}")
    tree = statements[0]
    if isinstance(tree, exp.Command):
        raise ParseError(f"unsupported statement: {tree.sql(dialect=dialect)[:60]}")
    return tree


def qualify_sql(tree: exp.Expr, schema: MappingSchema | SchemaDict, dialect: str) -> exp.Expr:
    """Normalize identifiers and qualify a copy of `tree` against `schema`."""
    normalized = normalize_identifiers(tree.copy(), dialect=dialect)
    return qualify(
        normalized,
        dialect=dialect,
        schema=schema if isinstance(schema, MappingSchema) else cast(dict[str, object], schema),
        validate_qualify_columns=True,
        quote_identifiers=True,
        identify=True,
    )


def parse_node(node: Node, schema: MappingSchema, dialect: str) -> ParsedModel | NotAnalyzable:
    if node.language and node.language != "sql":
        return NotAnalyzable(node, f"{node.language} model")
    if not node.compiled_code or not node.compiled_code.strip():
        return NotAnalyzable(node, "no compiled_code (run `dbt compile`)")
    try:
        raw = parse_sql(node.compiled_code, dialect)
    except ParseError as e:
        return NotAnalyzable(node, f"parse error: {_first_line(e)}")
    try:
        tree = qualify_sql(raw, schema, dialect)
    except OptimizeError as e:
        return NotAnalyzable(node, f"qualify error: {_first_line(e)}")
    except SqlglotError as e:
        return NotAnalyzable(node, f"sqlglot error: {_first_line(e)}")
    return ParsedModel(node=node, raw=raw, tree=tree, tables=tuple(physical_tables(tree)))


def parse_nodes(nodes: Iterable[Node], schema: SchemaDict, dialect: str) -> ParseResult:
    mapping = make_schema(schema, dialect)
    result = ParseResult()
    for node in nodes:
        outcome = parse_node(node, mapping, dialect)
        if isinstance(outcome, ParsedModel):
            result.parsed.append(outcome)
        else:
            result.not_analyzable.append(outcome)
    return result


def parse_artifacts(artifacts: Artifacts) -> ParseResult:
    return parse_nodes(artifacts.sql_nodes(), artifacts.schema, artifacts.dialect)


def _first_line(error: Exception) -> str:
    text = str(error).strip()
    return text.splitlines()[0] if text else type(error).__name__
