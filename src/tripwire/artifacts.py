"""Load dbt artifacts (manifest.json, catalog.json) into typed records.

Tripwire reads artifacts only. This module builds:

- a `Node` per model, source, seed and snapshot,
- a lookup from a normalized relation name to the node `unique_id`,
- the schema dict `{db: {schema: {table: {column: type}}}}` used by `qualify()`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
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


# Manifest schema versions tripwire reads: v12 is written by dbt-core 1.8 and later.
SUPPORTED_MANIFEST_VERSIONS: tuple[int, ...] = (12,)

_MANIFEST_VERSION = re.compile(r"/manifest/v(\d+)\.json$")

# Shown when manifest.json or catalog.json is missing or stale.
FIX_MANIFEST = "run `dbt compile` in the dbt project"
FIX_CATALOG = (
    "build the tables (`dbt run --empty` is enough, `dbt build` also gives the case 2 profile"
    " data), then run `dbt docs generate`"
)

# How many missing models an error or warning lists by name.
_LIST_LIMIT = 10


class ArtifactError(Exception):
    """An artifact file is missing, cannot be read, or cannot be used."""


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
    warnings: list[str] = field(default_factory=list)
    """Problems that do not stop the scan, e.g. models missing from catalog.json."""

    def sql_nodes(self) -> list[Node]:
        """Models and snapshots, sorted by unique_id."""
        return sorted((n for n in self.nodes.values() if n.has_sql), key=lambda n: n.unique_id)


def _read_json(path: Path, fix: str = "") -> dict[str, Any]:
    if not path.exists():
        raise ArtifactError(f"{path} not found" + (f": {fix}" if fix else ""))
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


def manifest_schema_version(metadata: Mapping[str, Any]) -> int | None:
    """The number in `metadata.dbt_schema_version`, e.g. 12 for `.../manifest/v12.json`."""
    match = _MANIFEST_VERSION.search(str(metadata.get("dbt_schema_version") or ""))
    return int(match.group(1)) if match else None


def check_manifest_version(metadata: Mapping[str, Any], path: Path) -> None:
    """Raise `ArtifactError` when the manifest schema is one tripwire cannot read.

    A manifest without `dbt_schema_version` (hand-written, as in unit tests) is accepted.
    """
    raw = metadata.get("dbt_schema_version")
    if raw is None:
        return
    version = manifest_schema_version(metadata)
    if version is not None and version in SUPPORTED_MANIFEST_VERSIONS:
        return
    dbt = f" (dbt {metadata['dbt_version']})" if metadata.get("dbt_version") else ""
    supported = ", ".join(f"v{v}" for v in SUPPORTED_MANIFEST_VERSIONS)
    if version is None:
        hint = "it is not a dbt manifest.json"
    elif version > max(SUPPORTED_MANIFEST_VERSIONS):
        hint = "upgrade dbt-tripwire, or compile with an older dbt-core"
    else:
        hint = "upgrade dbt-core to 1.8 or later and run `dbt compile` again"
    raise ArtifactError(
        f"{path}: manifest schema {raw}{dbt} is not supported; tripwire reads manifest"
        f" {supported} (dbt-core 1.8 and later): {hint}"
    )


def _generated_at(data: Mapping[str, Any], path: Path) -> datetime:
    """`metadata.generated_at` as an aware datetime; the file's mtime when it is missing."""
    raw = (data.get("metadata") or {}).get("generated_at")
    if isinstance(raw, str):
        try:
            value = datetime.fromisoformat(raw)
        except ValueError:
            pass
        else:
            return value if value.tzinfo else value.astimezone()
    return datetime.fromtimestamp(path.stat().st_mtime).astimezone()


def built_nodes(manifest: Mapping[str, Any]) -> list[str]:
    """Models, seeds and snapshots that exist as tables or views, so catalog.json lists them.

    Ephemeral models are inlined into their consumers and have no relation.
    """
    out = []
    for unique_id, raw in (manifest.get("nodes") or {}).items():
        if raw.get("resource_type") not in ("model", "seed", "snapshot"):
            continue
        config = raw.get("config") or {}
        if config.get("materialized") == "ephemeral" or config.get("enabled") is False:
            continue
        out.append(unique_id)
    return sorted(out)


def check_catalog(
    manifest: Mapping[str, Any],
    catalog: Mapping[str, Any],
    manifest_path: Path,
    catalog_path: Path,
) -> list[str]:
    """Compare catalog.json with manifest.json; return warnings, raise when it is stale.

    A catalog generated before the manifest is normal (`dbt docs generate`, then
    `dbt compile`) as long as it lists every built model. When it is older and misses models,
    it was generated for an older state of the project: `ArtifactError` with the commands to
    fix it. A newer catalog that misses models means they were never built: a warning, the
    models are not analyzable.
    """
    in_catalog = set(catalog.get("nodes") or {})
    missing = [uid for uid in built_nodes(manifest) if uid not in in_catalog]
    if not missing:
        return []
    names = ", ".join(uid.rsplit(".", 1)[-1] for uid in missing[:_LIST_LIMIT])
    if len(missing) > _LIST_LIMIT:
        names += f", … ({len(missing) - _LIST_LIMIT} more)"
    catalog_time = _generated_at(catalog, catalog_path)
    manifest_time = _generated_at(manifest, manifest_path)
    if catalog_time < manifest_time:
        raise ArtifactError(
            f"{catalog_path} is older than {manifest_path} and misses {len(missing)} of its"
            f" models ({names}): {FIX_CATALOG}"
        )
    return [
        f"{len(missing)} models are not in {catalog_path} (never built?), so they are not"
        f" analyzable: {names}. To include them: {FIX_CATALOG}"
    ]


def load_artifacts(
    manifest_path: Path, catalog_path: Path, dialect: str | None = None
) -> Artifacts:
    """Load manifest and catalog. `dialect` defaults to the manifest adapter type.

    Raises `ArtifactError` when a file is missing, the manifest schema is not supported or the
    catalog is older than the manifest and misses models.
    """
    manifest = _read_json(manifest_path, FIX_MANIFEST)
    metadata = manifest.get("metadata") or {}
    check_manifest_version(metadata, manifest_path)
    catalog = _read_json(catalog_path, FIX_CATALOG)
    warnings = check_catalog(manifest, catalog, manifest_path, catalog_path)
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
        warnings=warnings,
    )
