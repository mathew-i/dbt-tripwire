"""Load dbt artifacts (manifest.json, catalog.json) into typed records.

Tripwire reads artifacts only. This module builds:

- a `Node` per model, source, seed and snapshot,
- a lookup from a normalized relation name to the node `unique_id`,
- the schema dict `{db: {schema: {table: {column: type}}}}` used by `qualify()`.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlglot import exp
from sqlglot.errors import ParseError
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers

from tripwire.tests_index import TestIndex, build_test_index

RESOURCE_TYPES = ("model", "source", "seed", "snapshot")

# When several nodes share one relation (a seed read through source(), for example),
# the node with the lowest rank wins unless the reading model's depends_on decides.
_RESOURCE_RANK = {"model": 0, "snapshot": 1, "source": 2, "seed": 3}

RelationKey = tuple[str, str, str]
SchemaDict = dict[str, dict[str, dict[str, dict[str, str]]]]


class ArtifactError(Exception):
    """An artifact file is missing or cannot be read."""


@dataclass(frozen=True)
class Node:
    unique_id: str
    name: str
    resource_type: str
    relation_name: str | None
    compiled_code: str | None
    language: str | None
    depends_on: tuple[str, ...]
    config: Mapping[str, Any] = field(default_factory=dict)
    original_file_path: str | None = None
    patch_path: str | None = None
    meta: Mapping[str, Any] = field(default_factory=dict)
    """`meta` merged with `config.meta` (config wins). Read for `meta.tripwire.exceptions`."""
    source_name: str | None = None
    """For a source: the `name` of its `sources:` entry (the table is `name`)."""
    package_name: str | None = None

    @property
    def has_sql(self) -> bool:
        return self.resource_type in ("model", "snapshot")


@dataclass
class Artifacts:
    nodes: dict[str, Node]
    schema: SchemaDict
    relations: RelationLookup
    dialect: str
    adapter_type: str | None
    dbt_schema_version: str | None
    tests: TestIndex = field(default_factory=TestIndex)
    dbt_version: str | None = None
    """`metadata.dbt_version` of the manifest, e.g. `1.10.4`."""

    def sql_nodes(self) -> list[Node]:
        """Models and snapshots, sorted by unique_id."""
        return sorted((n for n in self.nodes.values() if n.has_sql), key=lambda n: n.unique_id)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ArtifactError(f"{path} not found")
    try:
        with path.open() as f:
            data: dict[str, Any] = json.load(f)
    except json.JSONDecodeError as e:
        raise ArtifactError(f"{path} is not valid JSON: {e}") from e
    return data


def _node_from_manifest(raw: Mapping[str, Any]) -> Node:
    depends_on = raw.get("depends_on") or {}
    return Node(
        unique_id=raw["unique_id"],
        name=raw["name"],
        resource_type=raw["resource_type"],
        relation_name=raw.get("relation_name"),
        compiled_code=raw.get("compiled_code"),
        language=raw.get("language"),
        depends_on=tuple(depends_on.get("nodes") or ()),
        config=raw.get("config") or {},
        original_file_path=raw.get("original_file_path"),
        patch_path=raw.get("patch_path"),
        meta={**(raw.get("meta") or {}), **((raw.get("config") or {}).get("meta") or {})},
        source_name=raw.get("source_name"),
        package_name=raw.get("package_name"),
    )


def normalize_relation(relation_name: str, dialect: str) -> RelationKey | None:
    """Turn a relation name (`"db"."schema"."table"` or `DB.SCHEMA.TABLE`) into a key.

    Identifiers are normalized the way the dialect resolves them, so the key matches
    the catalog, db and name of an `exp.Table` in a qualified tree.
    """
    try:
        table = exp.to_table(relation_name, dialect=dialect)
    except (ParseError, ValueError):
        return None
    table = normalize_identifiers(table, dialect=dialect)
    return table_key(table)


def table_key(table: exp.Table) -> RelationKey:
    """Key of a table node from a normalized (or qualified) tree."""
    return (table.catalog, table.db, table.name)


class RelationLookup:
    """Maps a normalized relation name to the dbt node(s) that own it."""

    def __init__(self, dialect: str) -> None:
        self.dialect = dialect
        self._by_key: dict[RelationKey, list[str]] = {}
        self._rank: dict[str, int] = {}

    def add(self, node: Node) -> None:
        if not node.relation_name:
            return
        key = normalize_relation(node.relation_name, self.dialect)
        if key is None:
            return
        self._by_key.setdefault(key, []).append(node.unique_id)
        self._rank[node.unique_id] = _RESOURCE_RANK.get(node.resource_type, 99)

    def candidates(self, key: RelationKey) -> list[str]:
        return sorted(self._by_key.get(key, []), key=lambda u: (self._rank[u], u))

    def resolve(self, key: RelationKey, depends_on: Iterable[str] = ()) -> str | None:
        """Return the unique_id for a relation key.

        If several nodes share the relation, prefer one the reading node depends on.
        """
        candidates = self.candidates(key)
        if not candidates:
            return None
        deps = set(depends_on)
        for unique_id in candidates:
            if unique_id in deps:
                return unique_id
        return candidates[0]

    def resolve_table(self, table: exp.Table, depends_on: Iterable[str] = ()) -> str | None:
        return self.resolve(table_key(table), depends_on)

    def __len__(self) -> int:
        return len(self._by_key)


def build_schema(catalog: Mapping[str, Any]) -> SchemaDict:
    """Build `{db: {schema: {table: {column: type}}}}` from catalog.json.

    Names are kept as the warehouse reports them; `parsing` normalizes them for the dialect.
    """
    schema: SchemaDict = {}
    for section in ("nodes", "sources"):
        for entry in (catalog.get(section) or {}).values():
            meta = entry["metadata"]
            columns = sorted(entry.get("columns", {}).values(), key=lambda c: c.get("index", 0))
            table = schema.setdefault(meta.get("database") or "", {}).setdefault(meta["schema"], {})
            table[meta["name"]] = {c["name"]: c["type"] for c in columns}
    return schema


def load_artifacts(
    manifest_path: Path, catalog_path: Path, dialect: str | None = None
) -> Artifacts:
    """Load manifest and catalog. `dialect` defaults to the manifest adapter type."""
    manifest = _read_json(manifest_path)
    catalog = _read_json(catalog_path)
    metadata = manifest.get("metadata") or {}
    adapter_type = metadata.get("adapter_type")
    dialect = dialect or adapter_type
    if not dialect:
        raise ArtifactError("cannot detect the SQL dialect; pass --dialect")

    nodes: dict[str, Node] = {}
    for section in ("nodes", "sources"):
        for raw in (manifest.get(section) or {}).values():
            if raw.get("resource_type") in RESOURCE_TYPES:
                node = _node_from_manifest(raw)
                nodes[node.unique_id] = node

    relations = RelationLookup(dialect)
    for node in nodes.values():
        relations.add(node)

    return Artifacts(
        nodes=nodes,
        schema=build_schema(catalog),
        relations=relations,
        dialect=dialect,
        adapter_type=adapter_type,
        dbt_schema_version=metadata.get("dbt_schema_version"),
        tests=build_test_index(manifest, dialect),
        dbt_version=metadata.get("dbt_version"),
    )
