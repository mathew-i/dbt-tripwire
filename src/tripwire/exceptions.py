"""Exceptions: findings the team accepts, and the baseline that accepts all current ones.

Exceptions live in `tripwire_exceptions.yml` at the root of the dbt project, or in a node's
yml under `meta: {tripwire: {exceptions: [...]}}`, so they move with the model:

```yaml
exceptions:
  - case: 21
    model: fct_orders           # node name or unique_id; in meta it defaults to the node
    column: discount            # optional
    fingerprint: "3f9a1c2e"     # optional; ties the exception to one expression
    reason: "discount defaults to 0 in stg_orders"   # required
    owner: aga                  # optional
    expires: 2027-06-30         # optional; the exception is valid through this day
```

A finding is matched by the most specific entry: one with its fingerprint, then one with
(model, case, column), then one with (model, case). An entry with a fingerprint matches only by
fingerprint. Statuses:

- no entry matches: the finding keeps its coverage status (`tripwire.coverage`: `covered`,
  `weakly_covered`, `partially_covered`, `missing`; `open` when coverage was not computed);
- `exception`: the deciding entry is valid; reported, never fails;
- `exception_expired`: the deciding entry is past `expires`; the finding fails again;
- `exception_orphaned`: an entry that matches no finding (the code was fixed or moved).

A `covered` finding needs no exception: entries are not matched against it, so an entry
whose findings all became covered (a test was added) is reported as orphaned.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from tripwire.artifacts import Node
from tripwire.rules.base import Finding
from tripwire.sqlutil import normalize_column

DEFAULT_EXCEPTIONS_FILE = "tripwire_exceptions.yml"

Status = Literal["open", "exception", "exception_expired"]
"""`open` in a `Decision` means no entry matches; the finding keeps its coverage status."""
FAILING_STATUSES: frozenset[str] = frozenset(
    {"open", "missing", "partially_covered", "exception_expired"}
)
"""Statuses that fail a scan. `open` is a finding whose coverage was not computed."""
UNACCEPTED_STATUSES: frozenset[str] = frozenset({"open", "missing", "partially_covered"})
"""Failing statuses without an exception: what `baseline` accepts."""
MatchLevel = Literal["fingerprint", "column", "model"]
_LEVELS: tuple[MatchLevel, ...] = ("fingerprint", "column", "model")


class ExceptionsError(Exception):
    """The exceptions file or a `meta` exception entry is invalid."""


class ExceptionEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case: int = Field(ge=1)
    model: str | None = None
    column: str | None = None
    fingerprint: str | None = None
    reason: str = Field(min_length=1)
    owner: str | None = None
    expires: date | None = None

    @field_validator("fingerprint", "column", "model", "owner", mode="before")
    @classmethod
    def _to_text(cls, value: object) -> object:
        # YAML reads `fingerprint: 12345678` as an int.
        return str(value) if isinstance(value, int) and not isinstance(value, bool) else value

    @field_validator("reason")
    @classmethod
    def _reason_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value


@dataclass(frozen=True)
class LoadedException:
    entry: ExceptionEntry
    source: str
    """Where the entry is written: `path:line`, or `yml path (meta of <unique_id>)`."""

    def describe(self) -> str:
        e = self.entry
        parts = [f"case {e.case}", e.model or "?"]
        if e.column:
            parts.append(e.column)
        if e.fingerprint:
            parts.append(e.fingerprint)
        return f"{' '.join(parts)} ({self.source})"


@dataclass
class ExceptionSet:
    entries: list[LoadedException] = field(default_factory=list)
    duplicates: list[tuple[LoadedException, LoadedException]] = field(default_factory=list)
    """Pairs of entries with the same case, model, column and fingerprint (later, earlier)."""


# --------------------------------------------------------------------------------- loading


def load_exceptions(path: Path | None, nodes: Mapping[str, Node] | None = None) -> ExceptionSet:
    """Load the exceptions file (if it exists) and `meta` entries of `nodes`; merge them."""
    entries: list[LoadedException] = []
    if path is not None and path.exists():
        entries.extend(_load_file(path))
    for node in sorted((nodes or {}).values(), key=lambda n: n.unique_id):
        entries.extend(_load_meta(node))
    return ExceptionSet(entries, _duplicates(entries))


def _load_file(path: Path) -> list[LoadedException]:
    try:
        text = path.read_text()
        data = yaml.safe_load(text)
        lines = _entry_lines(text)
    except yaml.YAMLError as e:
        raise ExceptionsError(f"{path} is not valid YAML: {e}") from e
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ExceptionsError(f"{path}: expected a mapping with an `exceptions` list")
    unknown = set(data) - {"exceptions"}
    if unknown:
        raise ExceptionsError(f"{path}: unknown top-level keys: {', '.join(sorted(unknown))}")
    raw = data.get("exceptions")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ExceptionsError(f"{path}: `exceptions` must be a list")
    out: list[LoadedException] = []
    for index, item in enumerate(raw):
        line = lines[index] if index < len(lines) else None
        source = f"{path}:{line}" if line else str(path)
        entry = _validate(item, f"{source}: exceptions[{index}]")
        if entry.model is None:
            raise ExceptionsError(f"{source}: exceptions[{index}]: `model` is required")
        out.append(LoadedException(entry, source))
    return out


def _entry_lines(text: str) -> list[int]:
    """1-based line of each item of the top-level `exceptions` list."""
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        return []
    for key, value in root.value:
        if key.value == "exceptions" and isinstance(value, yaml.SequenceNode):
            return [item.start_mark.line + 1 for item in value.value]
    return []


def _load_meta(node: Node) -> list[LoadedException]:
    tripwire = node.meta.get("tripwire")
    if not isinstance(tripwire, Mapping):
        return []
    raw = tripwire.get("exceptions")
    if raw is None:
        return []
    yml = _yml_path(node)
    source = f"{yml} (meta of {node.unique_id})"
    if not isinstance(raw, list):
        raise ExceptionsError(f"{source}: `meta.tripwire.exceptions` must be a list")
    out: list[LoadedException] = []
    for index, item in enumerate(raw):
        entry = _validate(item, f"{source}: exceptions[{index}]")
        if entry.model is None:
            entry = entry.model_copy(update={"model": node.unique_id})
        out.append(LoadedException(entry, source))
    return out


def _yml_path(node: Node) -> str:
    path = node.patch_path or node.original_file_path or node.unique_id
    return path.split("://", 1)[-1]


def _validate(item: Any, where: str) -> ExceptionEntry:
    if not isinstance(item, dict):
        raise ExceptionsError(f"{where}: expected a mapping")
    try:
        return ExceptionEntry.model_validate(item)
    except ValidationError as e:
        messages = []
        for error in e.errors():
            name = ".".join(str(p) for p in error["loc"]) or "entry"
            if error["type"] == "missing":
                hint = " (why the finding is accepted)" if name == "reason" else ""
                messages.append(f"`{name}` is required{hint}")
            elif error["type"] == "extra_forbidden":
                messages.append(f"unknown key `{name}`")
            else:
                messages.append(f"`{name}`: {error['msg']}")
        raise ExceptionsError(f"{where}: {'; '.join(messages)}") from e


def _duplicates(
    entries: Sequence[LoadedException],
) -> list[tuple[LoadedException, LoadedException]]:
    seen: dict[tuple[object, ...], LoadedException] = {}
    out: list[tuple[LoadedException, LoadedException]] = []
    for loaded in entries:
        e = loaded.entry
        model = (e.model or "").rsplit(".", 1)[-1].lower()
        key = (e.case, model, (e.column or "").lower(), e.fingerprint or "")
        if key in seen:
            out.append((loaded, seen[key]))
        else:
            seen[key] = loaded
    return out


# -------------------------------------------------------------------------------- matching


@dataclass(frozen=True)
class Decision:
    status: Status
    entry: LoadedException | None = None
    level: MatchLevel | None = None


@dataclass
class Matcher:
    exceptions: ExceptionSet
    dialect: str
    names: Mapping[str, str] = field(default_factory=dict)
    """unique_id -> node name, so `model: fct_orders` matches `model.pkg.fct_orders`."""
    today: date = field(default_factory=date.today)
    used: set[int] = field(default_factory=set)
    """Indexes of entries that matched at least one finding."""
    scope: Collection[str] | None = None
    """unique_ids of the models a `--select` scan ran on; None for a full scan. Entries for
    other models are neither used nor orphaned."""

    def decide(self, finding: Finding) -> Decision:
        best: dict[MatchLevel, list[tuple[int, LoadedException]]] = {}
        for index, loaded in enumerate(self.exceptions.entries):
            level = self._level(loaded.entry, finding)
            if level is not None:
                self.used.add(index)
                best.setdefault(level, []).append((index, loaded))
        for level in _LEVELS:
            candidates = best.get(level)
            if not candidates:
                continue
            valid = [c for c in candidates if not self.expired(c[1].entry)]
            chosen = (valid or candidates)[0][1]
            status: Status = "exception" if valid else "exception_expired"
            return Decision(status, chosen, level)
        return Decision("open")

    def expired(self, entry: ExceptionEntry) -> bool:
        return entry.expires is not None and entry.expires < self.today

    def orphaned(self) -> list[LoadedException]:
        """Entries that matched no finding; call after `decide` ran on every finding.

        In a `--select` scan only entries for a selected model can be orphaned.
        """
        return [
            e
            for i, e in enumerate(self.exceptions.entries)
            if i not in self.used and self.in_scope(e.entry)
        ]

    def in_scope(self, entry: ExceptionEntry) -> bool:
        """True when the entry's model was scanned (always in a full scan)."""
        if self.scope is None:
            return True
        return any(self._same_model(entry.model, unique_id) for unique_id in self.scope)

    def _level(self, entry: ExceptionEntry, finding: Finding) -> MatchLevel | None:
        if entry.case != finding.case or not self._same_model(entry.model, finding.model):
            return None
        if entry.fingerprint is not None:
            return "fingerprint" if entry.fingerprint == finding.fingerprint else None
        if entry.column is not None:
            column = normalize_column(entry.column, self.dialect)
            return "column" if any(c.column == column for c in finding.columns) else None
        return "model"

    def _same_model(self, model: str | None, unique_id: str) -> bool:
        if model is None:
            return False
        if model == unique_id:
            return True
        name = self.names.get(unique_id, unique_id.rsplit(".", 1)[-1])
        return model.lower() == name.lower()


@dataclass
class Applied:
    findings: list[Finding]
    orphaned: list[LoadedException]


def apply_exceptions(findings: Iterable[Finding], matcher: Matcher) -> Applied:
    """Set `status`, `exception_reason`, `exception_source` on every finding.

    `covered` findings are kept as they are; a finding no entry matches keeps its status.
    """
    out = []
    for finding in findings:
        if finding.status == "covered":
            out.append(finding)
            continue
        decision = matcher.decide(finding)
        entry = decision.entry
        out.append(
            replace(
                finding,
                status=decision.status if entry else finding.status,
                exception_reason=entry.entry.reason if entry else "",
                exception_source=entry.source if entry else "",
            )
        )
    return Applied(out, matcher.orphaned())


# -------------------------------------------------------------------------------- baseline


def baseline_entries(
    findings: Iterable[Finding], names: Mapping[str, str], today: date | None = None
) -> list[dict[str, Any]]:
    """One entry per failing finding without an exception (`missing`, `partially_covered`,
    or `open` when coverage was not computed), by fingerprint, with reason
    `baseline YYYY-MM`."""
    today = today or date.today()
    reason = f"baseline {today:%Y-%m}"
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    ordered = sorted(findings, key=lambda f: (f.model, f.case, f.snippet))
    for finding in ordered:
        if finding.status not in UNACCEPTED_STATUSES or finding.fingerprint in seen:
            continue
        seen.add(finding.fingerprint)
        entry: dict[str, Any] = {
            "case": finding.case,
            "model": names.get(finding.model, finding.model.rsplit(".", 1)[-1]),
        }
        columns = sorted({c.column for c in finding.columns})
        if len(columns) == 1:
            entry["column"] = columns[0]
        entry["fingerprint"] = finding.fingerprint
        entry["reason"] = reason
        entries.append(entry)
    return entries


_HEADER = """\
# Findings tripwire accepts. Each entry needs a `reason`; `fingerprint` ties it to one
# expression, `expires` (YYYY-MM-DD) makes it fail again after that day.
"""


def write_baseline(path: Path, entries: Sequence[Mapping[str, Any]]) -> None:
    """Add `entries` to the exceptions file, keeping what is there (comments included).

    The new entries are appended as text. If the result does not read back as the old list
    plus the new entries (e.g. the file uses a flow-style list), the file is rewritten.
    """
    if not entries:
        return
    block = render_entries(entries)
    if not path.exists() or not path.read_text().strip():
        path.write_text(_HEADER + "exceptions:\n" + block)
        return
    original = path.read_text()
    old = (yaml.safe_load(original) or {}).get("exceptions") or []
    appended = original.rstrip("\n") + "\n" + block
    try:
        check = (yaml.safe_load(appended) or {}).get("exceptions")
    except yaml.YAMLError:
        check = None
    if check == [*old, *(dict(e) for e in entries)]:
        path.write_text(appended)
        return
    path.write_text(
        _HEADER + yaml.safe_dump({"exceptions": [*old, *map(dict, entries)]}, sort_keys=False)
    )


def render_entries(entries: Sequence[Mapping[str, Any]]) -> str:
    lines: list[str] = []
    for entry in entries:
        for i, (key, value) in enumerate(entry.items()):
            prefix = "  - " if i == 0 else "    "
            lines.append(f"{prefix}{key}: {_scalar(value)}")
    return "\n".join(lines) + "\n"


def _scalar(value: object) -> str:
    """A YAML scalar, quoted only when it would not read back as the same string."""
    if isinstance(value, int | date):
        return str(value)
    return yaml.safe_dump(str(value), width=10_000).strip().removesuffix("...").strip()
