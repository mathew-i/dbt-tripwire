"""`tripwire suggest`: the dbt tests that would cover the failing findings.

For every failing finding (`missing`, `partially_covered`, `exception_expired`), each path with
coverage `missing` gets a test at its origin, the node where the upstream walk stopped:

| Case                      | Suggested test at the origin                                     |
| ------------------------- | ---------------------------------------------------------------- |
| 1, 13, 17, 21, 22, 44, 58 | the first `not_null_tests` test (default `not_null`)             |
| 2                         | the first `uniqueness_tests` test: on the key column, or for a  |
|                           | key of several columns one over all of them (`dbt_utils.unique_  |
|                           | combination_of_columns`) at a node every key column passes       |
| 5, left join key          | the first `relationships` test, to the right join key's relation |
| 5, filtered right column  | not_null, as for the null cases                                  |

Snippets are grouped by the yml file that declares the node (`patch_path` for models, seeds
and snapshots; `original_file_path` for sources). A model without a yml file gets a new
`<model>.yml` next to its SQL.

Some origins cannot be covered by a test: a column read from the nullable side of an outer join
in the finding model itself (`outer_join`), or a relation that is not in the manifest. Tests on
the finding model do not count, since they run after the model is built. For those findings
`suggest` prints an exception entry with an empty `reason`: the scan refuses it until someone
writes why the finding is acceptable, or the SQL is fixed (e.g. `COALESCE`).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from tripwire.artifacts import Node
from tripwire.config import DEFAULT_FAIL_ON, TripwireConfig
from tripwire.coverage import PathCoverage
from tripwire.exceptions import DEFAULT_EXCEPTIONS_FILE, render_entries
from tripwire.lineage import Origin
from tripwire.report import column_paths, finding_ids, ordered, short, snippet_text
from tripwire.rules import Finding, FindingColumn

SUGGEST_STATUSES: frozenset[str] = frozenset(DEFAULT_FAIL_ON)
"""Findings `suggest` writes tests for."""

_YML_KEYS = {"model": "models", "seed": "seeds", "snapshot": "snapshots"}


@dataclass
class TestSuggestion:
    """One test to add: `test` on `columns` of `node`."""

    __test__ = False  # not a pytest class

    node: str
    columns: tuple[str, ...]
    """One column for a column test; the key columns for a test over several columns."""
    test: str
    kwarg: str = "column_name"
    """The kwarg naming the column(s): `column_name` means a test under the column."""
    to: str | None = None
    """Relationships: unique_id of the related node."""
    to_field: str | None = None
    to_kwarg: str = "field"
    findings: list[Finding] = field(default_factory=list)

    @property
    def column_level(self) -> bool:
        return self.kwarg == "column_name"

    def key(self) -> tuple[object, ...]:
        return (self.node, self.columns, self.test, self.to, self.to_field)


@dataclass
class Untestable:
    """A failing finding (part) that no test can cover."""

    finding: Finding
    reasons: list[str] = field(default_factory=list)


@dataclass
class Suggestions:
    tests: list[TestSuggestion] = field(default_factory=list)
    untestable: list[Untestable] = field(default_factory=list)


def _first(
    mapping: Mapping[str, str], *, column_level: bool, default: tuple[str, str]
) -> tuple[str, str]:
    for name, kwarg in mapping.items():
        if (kwarg == "column_name") == column_level:
            return name, kwarg
    return default


class Suggester:
    def __init__(self, nodes: Mapping[str, Node], config: TripwireConfig | None = None) -> None:
        self.nodes = nodes
        self.config = config or TripwireConfig()
        self.not_null = _first(
            self.config.not_null_tests, column_level=True, default=("not_null", "column_name")
        )
        self.unique = _first(
            self.config.uniqueness_tests, column_level=True, default=("unique", "column_name")
        )
        self.unique_multi = _first(
            self.config.uniqueness_tests,
            column_level=False,
            default=("dbt_utils.unique_combination_of_columns", "combination_of_columns"),
        )
        self.relationships = next(
            iter(self.config.relationship_tests.items()), ("relationships", "field")
        )

    def build(
        self, findings: Iterable[Finding], statuses: Collection[str] = SUGGEST_STATUSES
    ) -> Suggestions:
        by_key: dict[tuple[object, ...], TestSuggestion] = {}
        untestable: list[Untestable] = []
        for finding in ordered(findings):
            if finding.status not in statuses:
                continue
            tests, reasons = self._finding(finding)
            for test in tests:
                kept = by_key.setdefault(test.key(), test)
                if finding not in kept.findings:
                    kept.findings.append(finding)
            if reasons or not tests:
                untestable.append(Untestable(finding, reasons or ["only weak tests on its paths"]))
        return Suggestions(list(by_key.values()), untestable)

    # ------------------------------------------------------------------------------ cases

    def _finding(self, finding: Finding) -> tuple[list[TestSuggestion], list[str]]:
        tests: list[TestSuggestion] = []
        reasons: list[str] = []
        if finding.case == 2:
            groups: dict[str, list[FindingColumn]] = {}
            for column in finding.columns:
                groups.setdefault(column.group, []).append(column)
            for group in groups.values():
                self._unique(finding, group, tests, reasons)
            return tests, reasons
        for column in finding.columns:
            for origin in _missing(column):
                reason = self._untestable(finding, origin)
                if reason:
                    reasons.append(f"{column.column}: {reason}")
                elif finding.case == 5 and column.role == "join_key_left":
                    test = self._relationship(finding, origin)
                    if test is None:
                        reasons.append(f"{column.column}: the right join key was not traced")
                    else:
                        tests.append(test)
                else:
                    name, kwarg = self.not_null
                    tests.append(TestSuggestion(origin.node, (origin.column,), name, kwarg))
        return tests, reasons

    def _unique(
        self,
        finding: Finding,
        group: Sequence[FindingColumn],
        tests: list[TestSuggestion],
        reasons: list[str],
    ) -> None:
        missing = [(c, o) for c in group for o in _missing(c)]
        if not missing:
            return
        if len(group) == 1:
            column, origin = missing[0]
            reason = self._untestable(finding, origin)
            if reason:
                reasons.append(f"{column.column}: {reason}")
                return
            name, kwarg = self.unique
            tests.append(TestSuggestion(origin.node, (origin.column,), name, kwarg))
            return
        # A key of several columns: one test over all of them, at the first origin node that
        # every key column's walk passes (with each column's name there).
        _, first = missing[0]
        node = first.node
        names: list[str] = []
        for column in group:
            at = {n: c for o in column.origins for n, c in o.steps()}
            if node not in at:
                keys = ", ".join(c.column for c in group)
                reasons.append(f"{keys}: the key columns do not meet at one node")
                return
            names.append(at[node])
        reason = self._untestable(finding, first)
        if reason:
            reasons.append(f"{', '.join(c.column for c in group)}: {reason}")
            return
        name, kwarg = self.unique_multi
        tests.append(TestSuggestion(node, tuple(names), name, kwarg))

    def _relationship(self, finding: Finding, origin: Origin) -> TestSuggestion | None:
        """`relationships` from the left key's origin to the relation the right key is read
        from (where the join reads it)."""
        for right in finding.related:
            for right_origin in right.origins:
                steps = right_origin.steps()
                if len(steps) < 2:
                    continue
                to, to_field = steps[1]
                if to not in self.nodes:
                    continue
                name, kwarg = self.relationships
                return TestSuggestion(
                    origin.node,
                    (origin.column,),
                    name,
                    "column_name",
                    to=to,
                    to_field=to_field,
                    to_kwarg=kwarg,
                )
        return None

    def _untestable(self, finding: Finding, origin: Origin) -> str:
        if origin.node == finding.model:
            if origin.kind == "outer_join":
                return (
                    f"read from the nullable side of an outer join in {short(finding.model)};"
                    " no test upstream proves it is not NULL"
                )
            return f"{origin.kind} in {short(finding.model)} itself; no test upstream covers it"
        if origin.node not in self.nodes or origin.kind == "unresolved":
            return f"{origin.node} is not in the manifest"
        return ""


def _missing(column: FindingColumn) -> list[Origin]:
    """Origins whose path has coverage `missing`."""
    out: list[Origin] = []
    for origin, path in column_paths(column):
        status = path.status if isinstance(path, PathCoverage) else "missing"
        if status == "missing" and origin not in out:
            out.append(origin)
    return out


# --------------------------------------------------------------------------------- render


def _strip_package(path: str) -> str:
    """`pkg://models/x.yml` -> `models/x.yml`."""
    return path.split("://", 1)[1] if "://" in path else path


def yml_file(node: Node) -> tuple[str, bool]:
    """The yml file that declares `node`, and whether it exists (False: a new file)."""
    if node.resource_type == "source":
        return _strip_package(node.original_file_path or "sources.yml"), True
    if node.patch_path:
        return _strip_package(node.patch_path), True
    sql = PurePosixPath(node.original_file_path or f"{node.name}.sql")
    return str(sql.with_name(f"{node.name}.yml")), False


def _version(text: str | None) -> tuple[int, int]:
    parts = (text or "").split(".")
    try:
        return int(parts[0]), int(parts[1])
    except (IndexError, ValueError):
        return (99, 0)


def _ref(node: Node) -> str:
    if node.resource_type == "source":
        return f"source('{node.source_name}', '{node.name}')"
    return f"ref('{node.name}')"


def _yml_name(column: str, dialect: str) -> str:
    # Snowflake normalizes unquoted names to upper case; yml usually has them in lower case.
    return column.lower() if dialect == "snowflake" else column


def _fixes(test: TestSuggestion, ids: Mapping[int, str]) -> list[str]:
    return [f"{ids[id(f)]} case {f.case} {short(f.model)} {f.fingerprint}" for f in test.findings]


@dataclass
class _Writer:
    tests_key: str
    use_arguments: bool
    dialect: str
    ids: Mapping[int, str]
    lines: list[str] = field(default_factory=list)

    def test(self, test: TestSuggestion, nodes: Mapping[str, Node], indent: int) -> None:
        pad = " " * indent
        for fix in _fixes(test, self.ids):
            self.lines.append(f"{pad}# fixes {fix}")
        args: list[tuple[str, str]] = []
        if test.to is not None:
            args.append(("to", _ref(nodes[test.to])))
            args.append((test.to_kwarg, _yml_name(test.to_field or "", self.dialect)))
        if not test.column_level:
            columns = ", ".join(_yml_name(c, self.dialect) for c in test.columns)
            args.append((test.kwarg, f"[{columns}]"))
        if not args:
            self.lines.append(f"{pad}- {test.test}")
            return
        self.lines.append(f"{pad}- {test.test}:")
        inner = indent + 4
        if self.use_arguments:
            self.lines.append(f"{' ' * inner}arguments:")
            inner += 2
        for key, value in args:
            self.lines.append(f"{' ' * inner}{key}: {value}")

    def node(self, node: Node, tests: Sequence[TestSuggestion], nodes: Mapping[str, Node]) -> None:
        """The node's entry; `indent` 2 under `models:`, 6 under a source's `tables:`."""
        indent = 6 if node.resource_type == "source" else 2
        pad = " " * indent
        self.lines.append(f"{pad}- name: {node.name}")
        level = [t for t in tests if not t.column_level]
        if level:
            self.lines.append(f"{pad}  {self.tests_key}:")
            for test in level:
                self.test(test, nodes, indent + 4)
        by_column: dict[str, list[TestSuggestion]] = {}
        for test in tests:
            if test.column_level:
                by_column.setdefault(test.columns[0], []).append(test)
        if by_column:
            self.lines.append(f"{pad}  columns:")
            for column, column_tests in sorted(by_column.items()):
                self.lines.append(f"{pad}    - name: {_yml_name(column, self.dialect)}")
                self.lines.append(f"{pad}      {self.tests_key}:")
                for test in column_tests:
                    self.test(test, nodes, indent + 8)


def render_suggestions(
    suggestions: Suggestions,
    nodes: Mapping[str, Node],
    *,
    dialect: str = "",
    dbt_version: str | None = None,
    all_findings: Sequence[Finding] = (),
    exceptions_file: str = DEFAULT_EXCEPTIONS_FILE,
) -> str:
    """yml snippets per file, then exception entries for findings no test can cover."""
    version = _version(dbt_version)
    if not all_findings:
        listed = [f for t in suggestions.tests for f in t.findings]
        listed += [u.finding for u in suggestions.untestable]
        all_findings = list({id(f): f for f in listed}.values())
    ids = finding_ids(ordered(all_findings))
    writer = _Writer(
        tests_key="data_tests" if version >= (1, 8) else "tests",
        use_arguments=version >= (1, 10),
        dialect=dialect,
        ids=ids,
    )
    lines = writer.lines

    files: dict[str, dict[str, list[TestSuggestion]]] = {}
    for test in suggestions.tests:
        path, _ = yml_file(nodes[test.node])
        files.setdefault(path, {}).setdefault(test.node, []).append(test)

    count = len(suggestions.tests)
    if count:
        lines.append(f"# {count} tests to add, by yml file. Merge each block into the file:")
        lines.append(f"# put the test under the column's `{writer.tests_key}:` (add the column if")
        lines.append("# it is not listed). Then run `dbt test`: a failing test means the data")
        lines.append("# has the problem.")
    else:
        lines.append("# No tests to suggest.")
    for path in sorted(files):
        exists = yml_file(nodes[next(iter(files[path]))])[1]
        lines.append("")
        lines.append(f"# {path}" + ("" if exists else "  (new file)"))
        by_node = files[path]
        sources = [n for n in by_node if nodes[n].resource_type == "source"]
        others = [n for n in by_node if nodes[n].resource_type != "source"]
        if not exists:
            lines.append("version: 2")
        if sources:
            lines.append("sources:")
            by_source: dict[str, list[str]] = {}
            for unique_id in sorted(sources):
                by_source.setdefault(nodes[unique_id].source_name or "", []).append(unique_id)
            for source_name, members in by_source.items():
                lines.append(f"  - name: {source_name}")
                lines.append("    tables:")
                for unique_id in members:
                    writer.node(nodes[unique_id], by_node[unique_id], nodes)
        by_kind: dict[str, list[str]] = {}
        for unique_id in sorted(others):
            key = _YML_KEYS.get(nodes[unique_id].resource_type, "models")
            by_kind.setdefault(key, []).append(unique_id)
        for key, members in by_kind.items():
            lines.append(f"{key}:")
            for unique_id in members:
                writer.node(nodes[unique_id], by_node[unique_id], nodes)

    if suggestions.untestable:
        lines.append("")
        lines.append(
            f"# {len(suggestions.untestable)} findings no test can cover. Fix the SQL (e.g."
            " COALESCE)"
        )
        lines.append("# or accept them: fill in `reason`, the scan refuses an empty one.")
        lines.append("")
        lines.append(f"# {exceptions_file}")
        lines.append("exceptions:")
        for item in suggestions.untestable:
            finding = item.finding
            fid = ids[id(finding)]
            lines.append(f"  # {fid} case {finding.case} {short(finding.model)}:")
            lines.append(f"  #   {snippet_text(finding)}")
            for reason in item.reasons:
                lines.append(f"  #   {reason}")
            entry: dict[str, object] = {"case": finding.case, "model": short(finding.model)}
            columns = sorted({c.column for c in finding.columns})
            if len(columns) == 1:
                entry["column"] = columns[0]
            entry["fingerprint"] = finding.fingerprint
            entry["reason"] = ""
            lines.append(render_entries([entry]).rstrip("\n"))
    return "\n".join(lines) + "\n"
