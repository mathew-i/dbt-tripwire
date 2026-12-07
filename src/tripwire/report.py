"""Reports: CSV and JSON for people and CI, the summary per case and status, exit codes.

The CSV has one row per finding column per origin (a column read from a `UNION` has one origin
per branch):

| Column            | What                                                                 |
| ----------------- | -------------------------------------------------------------------- |
| `finding_id`      | `F001`, … in report order (case, model, snippet); not stable across  |
|                   | scans, use `fingerprint` to track a finding                          |
| `case`            | case number from the silent killers list                             |
| `model`           | name of the model the pattern is in                                  |
| `snippet`         | the matched SQL, whitespace collapsed                                |
| `column`, `role`  | the column as read in the model, and its part in the pattern         |
| `path`            | node names walked upstream, `>`-separated, finding model first       |
| `origin_*`        | where the walk stopped: unique_id, column name there, origin kind    |
| `coverage_status` | coverage of this path: `covered`, `weakly_covered`, `missing`        |
| `status`          | the finding's status, the one `--fail-on` looks at                   |
| `test_*`          | the test on this path: the sufficient one, else the nearest weak one |
| `fingerprint`     | stable id of the finding (model, case, columns, normalized SQL)      |
| `note`            | rule note, and the exception reason when one matches                 |

JSON has the same information nested (finding > columns > origins), plus the summary, the
orphaned exceptions and the scan metadata.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from tripwire.config import STATUSES
from tripwire.coverage import PathCoverage, TestHit
from tripwire.exceptions import LoadedException
from tripwire.lineage import Origin
from tripwire.rules import Finding, FindingColumn

ReportFormat = Literal["csv", "json"]

CSV_COLUMNS: tuple[str, ...] = (
    "finding_id",
    "case",
    "model",
    "snippet",
    "column",
    "role",
    "path",
    "origin_node",
    "origin_column",
    "origin_kind",
    "coverage_status",
    "status",
    "test_name",
    "test_node",
    "test_column",
    "fingerprint",
    "note",
)

FINDING_STATUSES: tuple[str, ...] = tuple(s for s in STATUSES if s != "exception_orphaned")
"""Statuses a finding can have; `exception_orphaned` belongs to exception entries."""

EXIT_OK = 0
EXIT_FAILING = 1


def short(unique_id: str) -> str:
    """`model.pkg.fct_orders` -> `fct_orders`."""
    return unique_id.rsplit(".", 1)[-1]


def ordered(findings: Iterable[Finding]) -> list[Finding]:
    """Findings in report order: case, model, snippet, fingerprint."""
    return sorted(findings, key=lambda f: (f.case, f.model, f.snippet, f.fingerprint))


def finding_ids(findings: Sequence[Finding]) -> dict[int, str]:
    """`id(finding)` -> `F001`, … for findings already in report order."""
    width = max(3, len(str(len(findings))))
    return {id(f): f"F{i:0{width}d}" for i, f in enumerate(findings, start=1)}


def finding_note(finding: Finding) -> str:
    """The rule note, followed by the exception reason when an exception matches."""
    note = finding.note
    if finding.exception_reason:
        accepted = f"{finding.status}: {finding.exception_reason}"
        note = f"{note}; {accepted}" if note else accepted
    return note


def snippet_text(finding: Finding) -> str:
    return " ".join(finding.snippet.split())


def path_hit(path: PathCoverage | None) -> TestHit | None:
    """The test shown for a path: the sufficient one, else the nearest weak one."""
    if path is None:
        return None
    return path.test or (path.weak[0] if path.weak else None)


def column_paths(column: FindingColumn) -> list[tuple[Origin, PathCoverage | None]]:
    """Each origin of the column with its coverage path (paths are built per origin)."""
    paths = column.coverage.paths if column.coverage is not None else ()
    out: list[tuple[Origin, PathCoverage | None]] = []
    for index, origin in enumerate(column.origins):
        path = paths[index] if index < len(paths) else None
        out.append((origin, path))
    return out


# ------------------------------------------------------------------------------------- CSV


def report_rows(findings: Iterable[Finding]) -> list[dict[str, str]]:
    """CSV rows: one per finding column per origin, in report order."""
    findings = ordered(findings)
    ids = finding_ids(findings)
    rows: list[dict[str, str]] = []
    for finding in findings:
        base = {
            "finding_id": ids[id(finding)],
            "case": str(finding.case),
            "model": short(finding.model),
            "snippet": snippet_text(finding),
            "status": finding.status,
            "fingerprint": finding.fingerprint,
            "note": finding_note(finding),
        }
        for column in finding.columns:
            pairs: list[tuple[Origin | None, PathCoverage | None]] = list(column_paths(column))
            if not pairs:
                pairs = [(None, None)]
            for origin, path in pairs:
                hit = path_hit(path)
                status = path.status if path is not None else ""
                if not status and column.coverage is not None:
                    status = column.coverage.status
                row = {
                    **base,
                    "column": column.column,
                    "role": column.role,
                    "path": ">".join(short(n) for n in origin.path) if origin else "",
                    "origin_node": origin.node if origin else "",
                    "origin_column": origin.column if origin else "",
                    "origin_kind": origin.kind if origin else "",
                    "coverage_status": status,
                    "test_name": hit.name if hit else "",
                    "test_node": hit.node if hit else "",
                    "test_column": hit.column if hit else "",
                }
                rows.append({key: row[key] for key in CSV_COLUMNS})
    return rows


def render_csv(findings: Iterable[Finding]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(report_rows(findings))
    return out.getvalue()


# ------------------------------------------------------------------------------------ JSON


@dataclass
class ReportMeta:
    """Scan facts that go into the JSON report."""

    tripwire_version: str = ""
    dialect: str = ""
    semantics: str = ""
    """`duckdb` or `snowflake`: whose NULL rules case 44 applied."""
    dbt_version: str | None = None
    fail_on: Sequence[str] = ()
    runtime_seconds: float | None = None
    counts: Mapping[str, int] = field(default_factory=dict)
    """Scan counters, e.g. `parsed`, `not_analyzable`, `profile_queries`."""
    selection: Mapping[str, Any] | None = None
    """`--select`/`--exclude`/`--selector`/`--state` and the selected model count; None for a
    scan of the whole project."""


def _hit_json(hit: TestHit) -> dict[str, Any]:
    return {
        "name": hit.name,
        "node": hit.node,
        "column": hit.column,
        "test_id": hit.test_id,
        "weak_reason": hit.weak_reason or None,
    }


def _origin_json(origin: Origin, path: PathCoverage | None) -> dict[str, Any]:
    return {
        "node": origin.node,
        "column": origin.column,
        "kind": origin.kind,
        "detail": origin.detail or None,
        "path": list(origin.path),
        "coverage": None
        if path is None
        else {
            "status": path.status,
            "test": _hit_json(path.test) if path.test else None,
            "weak_tests": [_hit_json(w) for w in path.weak],
            "path": list(path.path),
        },
    }


def _finding_json(finding: Finding, finding_id: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "finding_id": finding_id,
        "case": finding.case,
        "model": finding.model,
        "model_name": short(finding.model),
        "snippet": snippet_text(finding),
        "expression": finding.expression,
        "fingerprint": finding.fingerprint,
        "status": finding.status,
        "coverage_status": finding.coverage_status,
        "note": finding.note or None,
        "exception": {"reason": finding.exception_reason, "source": finding.exception_source}
        if finding.exception_reason
        else None,
        "columns": [
            {
                "column": c.column,
                "role": c.role,
                "relation": c.relation,
                "group": c.group or None,
                "coverage_status": c.coverage.status if c.coverage else None,
                "requirement": c.coverage.requirement if c.coverage else None,
                "origins": [_origin_json(o, p) for o, p in column_paths(c)],
            }
            for c in finding.columns
        ],
    }
    if finding.case == 2:
        out["case_2"] = {
            "one_side": finding.one_side,
            "evidence": finding.evidence,
            "left_dup_ratio": finding.left_dup_ratio,
            "right_dup_ratio": finding.right_dup_ratio,
            "profiled": finding.profiled,
        }
    return out


def _orphan_json(loaded: LoadedException) -> dict[str, Any]:
    e = loaded.entry
    return {
        "status": "exception_orphaned",
        "case": e.case,
        "model": e.model,
        "column": e.column,
        "fingerprint": e.fingerprint,
        "reason": e.reason,
        "source": loaded.source,
    }


def report_json(
    findings: Iterable[Finding],
    orphaned: Sequence[LoadedException] = (),
    meta: ReportMeta | None = None,
) -> dict[str, Any]:
    meta = meta or ReportMeta()
    findings = ordered(findings)
    ids = finding_ids(findings)
    fail_on = list(meta.fail_on)
    return {
        "tripwire_version": meta.tripwire_version,
        "dialect": meta.dialect,
        "semantics": meta.semantics or None,
        "dbt_version": meta.dbt_version,
        "runtime_seconds": meta.runtime_seconds,
        "counts": dict(meta.counts),
        "selection": dict(meta.selection) if meta.selection is not None else None,
        "fail_on": fail_on,
        "summary": {
            "findings": len(findings),
            "failing": len(failing(findings, orphaned, fail_on)),
            "by_status": status_counts(findings, orphaned),
            "by_case": {str(case): counts for case, counts in case_counts(findings).items()},
        },
        "findings": [_finding_json(f, ids[id(f)]) for f in findings],
        "orphaned_exceptions": [_orphan_json(o) for o in orphaned],
    }


def render_json(
    findings: Iterable[Finding],
    orphaned: Sequence[LoadedException] = (),
    meta: ReportMeta | None = None,
) -> str:
    return json.dumps(report_json(findings, orphaned, meta), indent=2) + "\n"


def render(
    fmt: ReportFormat,
    findings: Iterable[Finding],
    orphaned: Sequence[LoadedException] = (),
    meta: ReportMeta | None = None,
) -> str:
    if fmt == "json":
        return render_json(findings, orphaned, meta)
    return render_csv(findings)


# --------------------------------------------------------------------------------- summary


def status_counts(
    findings: Iterable[Finding], orphaned: Sequence[LoadedException] = ()
) -> dict[str, int]:
    counts = Counter(f.status for f in findings)
    out = {s: counts.get(s, 0) for s in FINDING_STATUSES}
    out |= {s: n for s, n in counts.items() if s not in out}  # e.g. `open`
    out["exception_orphaned"] = len(orphaned)
    return out


def case_counts(findings: Iterable[Finding]) -> dict[int, dict[str, int]]:
    """Per case: the number of findings per status."""
    by_case: dict[int, Counter[str]] = {}
    for finding in findings:
        by_case.setdefault(finding.case, Counter())[finding.status] += 1
    return {
        case: {s: counts.get(s, 0) for s in FINDING_STATUSES}
        for case, counts in sorted(by_case.items())
    }


def summary_table(findings: Sequence[Finding], orphaned: Sequence[LoadedException] = ()) -> str:
    """Findings per case (rows) and status (columns), with totals."""
    by_case = case_counts(findings)
    header = ("CASE", *FINDING_STATUSES, "TOTAL")
    rows = [
        (str(case), *(str(counts[s]) for s in FINDING_STATUSES), str(sum(counts.values())))
        for case, counts in by_case.items()
    ]
    totals = status_counts(findings)
    rows.append(("all", *(str(totals[s]) for s in FINDING_STATUSES), str(len(findings))))
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(
            v.rjust(w) if i else v.ljust(w)
            for i, (v, w) in enumerate(zip(row, widths, strict=True))
        )
        for row in [header, *rows]
    ]
    if orphaned:
        lines.append(f"exception_orphaned: {len(orphaned)}")
    return "\n".join(line.rstrip() for line in lines)


# ------------------------------------------------------------------------------ exit codes


def failing(
    findings: Iterable[Finding],
    orphaned: Sequence[LoadedException],
    fail_on: Collection[str],
) -> list[Finding | LoadedException]:
    """What makes the scan fail: findings whose status is in `fail_on`, and orphaned
    exceptions when `exception_orphaned` is in it."""
    out: list[Finding | LoadedException] = [f for f in findings if f.status in fail_on]
    if "exception_orphaned" in fail_on:
        out.extend(orphaned)
    return out


def exit_code(
    findings: Iterable[Finding], orphaned: Sequence[LoadedException], fail_on: Collection[str]
) -> int:
    """0 when nothing fails, 1 otherwise. Tool errors (exit code 2) are raised earlier."""
    return EXIT_FAILING if failing(findings, orphaned, fail_on) else EXIT_OK
