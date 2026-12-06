"""Phase 7: CSV / JSON reports, the summary per case and status, exit codes."""

import csv
import io
import json
import os
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.cli import app
from tripwire.coverage import ColumnCoverage, PathCoverage
from tripwire.exceptions import ExceptionEntry, LoadedException
from tripwire.lineage import Origin
from tripwire.report import (
    CSV_COLUMNS,
    exit_code,
    render_csv,
    render_json,
    report_rows,
    summary_table,
)
from tripwire.rules import Finding, FindingColumn

GOLDEN = Path(__file__).parent / "golden" / "fixture_report.csv"
RANK = {"covered": 0, "weakly_covered": 1, "missing": 2}


def _short(unique_id: str) -> str:
    return unique_id.rsplit(".", 1)[-1]


def _scan(target_dir: Path, tmp_path: Path, *extra: str) -> Any:
    return CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--exceptions",
            str(tmp_path / "no_exceptions.yml"),
            *extra,
        ],
    )


@pytest.fixture(scope="module")
def reports(target_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """CSV text and parsed JSON of a scan of the unmodified fixture, without exceptions."""
    tmp = tmp_path_factory.mktemp("report")
    started = time.perf_counter()
    result = _scan(
        target_dir, tmp, "--out", str(tmp / "report.csv"), "--out", str(tmp / "report.json")
    )
    elapsed = time.perf_counter() - started
    assert result.exit_code == 1, result.output
    return {
        "csv": (tmp / "report.csv").read_text(),
        "json": json.loads((tmp / "report.json").read_text()),
        "stdout": result.stdout,
        "elapsed": elapsed,
    }


def _rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


# ------------------------------------------------------------------------------- golden CSV


def test_csv_equals_golden_file(reports: dict[str, Any]) -> None:
    """The exact CSV of the fixture. Regenerate with `UPDATE_GOLDEN=1 uv run pytest`."""
    if os.environ.get("UPDATE_GOLDEN"):
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(reports["csv"])
    assert reports["csv"] == GOLDEN.read_text()


def test_csv_rows_equal_expected_findings(reports: dict[str, Any], fixture_dir: Path) -> None:
    """Every report row is a column origin of `expected_findings.yml`, and the other way round,
    with the finding's status and each column's coverage and test."""
    with (fixture_dir / "expected_findings.yml").open() as f:
        expected = yaml.safe_load(f)["findings"]
    rows = _rows(reports["csv"])
    assert list(rows[0]) == list(CSV_COLUMNS)

    def origin_key(r: dict[str, str]) -> tuple[str, ...]:
        return tuple(
            r[k]
            for k in (
                "case",
                "model",
                "column",
                "role",
                "path",
                "origin_node",
                "origin_column",
                "origin_kind",
            )
        )

    want_rows: Counter[tuple[str, ...]] = Counter()
    for e in expected:
        for c in e["columns"]:
            for o in c["origins"]:
                want_rows[
                    (
                        str(e["case"]),
                        _short(e["model"]),
                        c["column"],
                        c["role"],
                        ">".join(_short(p) for p in o["path"]),
                        o["node"],
                        o["column"],
                        o["kind"],
                    )
                ] += 1
    assert Counter(origin_key(r) for r in rows) == want_rows

    # Per finding: its status. Per column: the worst path status, and the expected test on
    # one of its paths.
    by_finding: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        by_finding.setdefault(row["finding_id"], []).append(row)

    def finding_key(rs: list[dict[str, str]]) -> tuple[object, ...]:
        cols = frozenset((r["column"], r["role"], r["path"]) for r in rs)
        return (rs[0]["case"], rs[0]["model"], cols)

    got = Counter((finding_key(rs), rs[0]["status"]) for rs in by_finding.values())
    want: Counter[tuple[object, ...]] = Counter()
    for e in expected:
        cols = frozenset(
            (c["column"], c["role"], ">".join(_short(p) for p in o["path"]))
            for c in e["columns"]
            for o in c["origins"]
        )
        want[((str(e["case"]), _short(e["model"]), cols), e["coverage"])] += 1
    assert got == want

    for e in expected:
        for c in e["columns"]:
            paths = {">".join(_short(p) for p in o["path"]) for o in c["origins"]}
            mine = [
                r
                for r in rows
                if (r["case"], r["model"], r["column"], r["role"])
                == (str(e["case"]), _short(e["model"]), c["column"], c["role"])
                and r["path"] in paths
            ]
            status = max((r["coverage_status"] for r in mine), key=RANK.__getitem__)
            assert status == c["coverage"]["status"], (e["id"], c["column"])
            if "test" in c["coverage"]:
                tests = {(r["test_name"], r["test_node"]) for r in mine}
                assert (c["coverage"]["test"], c["coverage"]["node"]) in tests, e["id"]


def test_csv_ids_and_fingerprints(reports: dict[str, Any]) -> None:
    rows = _rows(reports["csv"])
    ids = list(dict.fromkeys(r["finding_id"] for r in rows))
    assert ids == [f"F{i:03d}" for i in range(1, 22)]
    # One fingerprint per finding.
    assert len({r["fingerprint"] for r in rows}) == 21
    # A UNION column has one row per branch, each with its own coverage.
    union = [r for r in rows if r["model"] == "fct_order_events"]
    assert [(r["origin_kind"], r["coverage_status"]) for r in union] == [
        ("guarded_by_filter", "covered"),
        ("source", "missing"),
    ]
    assert union[0]["test_name"] == "IS NOT NULL filter"
    # Case 44 CONCAT keeps the dialect note.
    concat = [r for r in rows if r["snippet"].startswith("CONCAT(")]
    assert concat and all(r["note"] == "DuckDB/Snowflake difference" for r in concat)


# ------------------------------------------------------------------------------------- JSON


def test_json_report(reports: dict[str, Any]) -> None:
    report = reports["json"]
    assert report["dialect"] == "duckdb"
    assert report["fail_on"] == ["missing", "partially_covered", "exception_expired"]
    assert report["runtime_seconds"] > 0
    assert report["counts"]["parsed"] == 17
    summary = report["summary"]
    assert (summary["findings"], summary["failing"]) == (21, 16)
    assert summary["by_status"] == {
        "covered": 4,
        "weakly_covered": 1,
        "partially_covered": 6,
        "missing": 10,
        "exception": 0,
        "exception_expired": 0,
        "exception_orphaned": 0,
    }
    assert summary["by_case"]["2"]["covered"] == 3
    assert sum(sum(c.values()) for c in summary["by_case"].values()) == 21
    # The same findings and ids as the CSV.
    csv_ids = {(r["finding_id"], r["fingerprint"]) for r in _rows(reports["csv"])}
    assert {(f["finding_id"], f["fingerprint"]) for f in report["findings"]} == csv_ids
    (u04,) = [f for f in report["findings"] if f["case"] == 2 and f["model_name"] == "fct_orders"]
    assert u04["case_2"]["one_side"] == "right"
    (column,) = u04["columns"]
    (origin,) = column["origins"]
    assert origin["coverage"]["test"]["name"] == "unique"
    assert origin["coverage"]["path"][-1] == "model.tripwire_fixture.stg_customers"


def test_summary_table_printed(reports: dict[str, Any]) -> None:
    out = reports["stdout"]
    assert "CASE  covered  weakly_covered  partially_covered  missing" in out
    lines = {line.split()[0]: line.split()[1:] for line in out.splitlines() if line[:4].strip()}
    assert lines["all"] == ["4", "1", "6", "10", "0", "0", "21"]
    assert lines["58"] == ["0", "0", "0", "3", "0", "0", "3"]
    assert "Result: FAIL (--fail-on missing,partially_covered,exception_expired)" in out


def test_runtime_under_10_seconds(reports: dict[str, Any]) -> None:
    """Phase 7 budget for the fixture; the runtime is in the output and the JSON report."""
    assert reports["elapsed"] < 10
    assert reports["json"]["runtime_seconds"] < 10
    assert "Runtime: " in reports["stdout"]


# ------------------------------------------------------------------------------- exit codes


def test_fail_on_none_passes(target_dir: Path, tmp_path: Path) -> None:
    result = _scan(target_dir, tmp_path, "--fail-on", "none")
    assert result.exit_code == 0, result.output
    assert "Status: 0 failing" in result.stdout
    assert "Result: PASS (--fail-on none)" in result.stdout


def test_fail_on_chooses_statuses(target_dir: Path, tmp_path: Path) -> None:
    # Only weakly_covered fails: there is one (U21).
    result = _scan(target_dir, tmp_path, "--fail-on", "weakly_covered")
    assert result.exit_code == 1, result.output
    assert "Status: 1 failing" in result.stdout
    # covered and exception: 4 covered findings fail.
    result = _scan(target_dir, tmp_path, "--fail-on", "covered,exception")
    assert result.exit_code == 1
    assert "Status: 4 failing" in result.stdout


def test_fail_on_unknown_status_exits_2(target_dir: Path, tmp_path: Path) -> None:
    result = _scan(target_dir, tmp_path, "--fail-on", "missing,broken")
    assert result.exit_code == 2
    assert "unknown status broken" in result.output


def test_fail_on_from_config(target_dir: Path, tmp_path: Path) -> None:
    config = tmp_path / "tripwire.yml"
    config.write_text("fail_on: [exception_expired]\n")
    result = _scan(target_dir, tmp_path, "--config", str(config))
    assert result.exit_code == 0, result.output
    # The command line wins over the config.
    result = _scan(target_dir, tmp_path, "--config", str(config), "--fail-on", "missing")
    assert result.exit_code == 1


def test_bad_format_exits_2(target_dir: Path, tmp_path: Path) -> None:
    result = _scan(target_dir, tmp_path, "--out", str(tmp_path / "r.txt"), "--format", "xml")
    assert result.exit_code == 2
    assert "--format must be csv or json" in result.output


def test_enabled_cases_from_config(target_dir: Path, tmp_path: Path) -> None:
    config = tmp_path / "tripwire.yml"
    config.write_text("enabled_cases: [44]\n")
    result = _scan(target_dir, tmp_path, "--config", str(config), "--out", str(tmp_path / "r.csv"))
    assert result.exit_code == 1, result.output
    assert "Cases: 44 (enabled_cases)" in result.stdout
    assert "Profile: off (case 2 disabled)" in result.stdout
    assert {r["case"] for r in _rows((tmp_path / "r.csv").read_text())} == {"44"}


def test_dialect_from_config(target_dir: Path, tmp_path: Path) -> None:
    config = tmp_path / "tripwire.yml"
    config.write_text("dialect: snowflake\n")
    result = _scan(target_dir, tmp_path, "--config", str(config), "--no-profile")
    assert "Dialect: snowflake" in result.stdout
    result = _scan(
        target_dir, tmp_path, "--config", str(config), "--no-profile", "--dialect", "duckdb"
    )
    assert "Dialect: duckdb" in result.stdout


# ----------------------------------------------------------------------------------- units


def _finding(status: str, case: int = 21) -> Finding:
    origin = Origin(
        "source.p.s.t", "a", "source", ("model.p.m", "source.p.s.t"), columns=("a", "a")
    )
    path = PathCoverage(origin, "missing", None, (), origin.path)
    column = FindingColumn(
        "a", "source.p.s.t", "operand", (origin,), coverage=ColumnCoverage("missing", (path,))
    )
    return Finding(
        case, "model.p.m", "a + b", (column,), expression=f"a + b {status}", status=status
    )


def _orphan() -> LoadedException:
    return LoadedException(ExceptionEntry(case=21, model="m", reason="old"), "x.yml:3")


def test_exit_code_units() -> None:
    default = ["missing", "partially_covered", "exception_expired"]
    assert exit_code([_finding("covered"), _finding("weakly_covered")], [], default) == 0
    assert exit_code([_finding("exception")], [], default) == 0
    assert exit_code([_finding("missing")], [], default) == 1
    assert exit_code([_finding("exception_expired")], [], default) == 1
    assert exit_code([_finding("missing")], [], []) == 0
    # Orphaned exceptions fail only when asked for.
    assert exit_code([], [_orphan()], default) == 0
    assert exit_code([], [_orphan()], [*default, "exception_orphaned"]) == 1


def test_report_units() -> None:
    findings = [_finding("missing", 22), _finding("exception", 21)]
    rows = report_rows(findings)
    assert [(r["finding_id"], r["case"], r["status"]) for r in rows] == [
        ("F001", "21", "exception"),
        ("F002", "22", "missing"),
    ]
    assert rows[0]["path"] == "m>t"
    assert render_csv(findings).splitlines()[0] == ",".join(CSV_COLUMNS)
    report = json.loads(render_json(findings, [_orphan()]))
    assert report["summary"]["by_status"]["exception_orphaned"] == 1
    assert report["orphaned_exceptions"][0]["source"] == "x.yml:3"
    table = summary_table(findings, [_orphan()])
    assert table.splitlines()[-1] == "exception_orphaned: 1"
