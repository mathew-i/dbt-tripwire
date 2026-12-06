"""Phase 6 on the fixture: coverage statuses match expected_findings.yml."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.artifacts import Artifacts, load_artifacts
from tripwire.cardinality import Cardinality
from tripwire.cli import app
from tripwire.config import TripwireConfig
from tripwire.coverage import Coverage
from tripwire.lineage import Lineage
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.profile import DuckDBBackend, Profiler, duckdb_path_from_profile
from tripwire.rules import Finding, detect_models

FX = "model.tripwire_fixture."
SRC = "source.tripwire_fixture.shop."

Key = tuple[str, int, frozenset[tuple[str, str, str]]]


@pytest.fixture(scope="module")
def expected(fixture_dir: Path) -> list[dict[str, Any]]:
    with (fixture_dir / "expected_findings.yml").open() as f:
        findings: list[dict[str, Any]] = yaml.safe_load(f)["findings"]
    return findings


@pytest.fixture(scope="module")
def artifacts(target_dir: Path) -> Artifacts:
    return load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")


@pytest.fixture(scope="module")
def detected(artifacts: Artifacts, fixture_dir: Path) -> Iterator[list[Finding]]:
    """Findings with origins, before coverage: as `tripwire scan` detects them."""
    result = parse_artifacts(artifacts)
    profiler = Profiler(DuckDBBackend(duckdb_path_from_profile(fixture_dir)), "duckdb")
    try:
        yield detect_models(
            result.parsed,
            artifacts.relations,
            make_schema(artifacts.schema, artifacts.dialect),
            artifacts.dialect,
            cardinality=Cardinality.from_artifacts(artifacts, result.parsed, profiler=profiler),
            lineage=Lineage.from_artifacts(
                artifacts, result.parsed, not_analyzable=result.not_analyzable
            ),
        )
    finally:
        profiler.close()


@pytest.fixture(scope="module")
def findings(artifacts: Artifacts, detected: list[Finding]) -> list[Finding]:
    return Coverage(artifacts.tests, TripwireConfig(), artifacts.dialect).apply(detected)


def _key(finding: Finding) -> Key:
    return (
        finding.model,
        finding.case,
        frozenset((c.column, c.relation, c.role) for c in finding.columns),
    )


def _expected_key(entry: dict[str, Any]) -> Key:
    columns = frozenset((c["column"], c["relation"], c["role"]) for c in entry["columns"])
    return (entry["model"], entry["case"], columns)


def _by_id(expected: list[dict[str, Any]], findings: list[Finding]) -> dict[str, Finding]:
    by_key = {_key(f): f for f in findings}
    return {e["id"]: by_key[_expected_key(e)] for e in expected}


def test_coverage_matches_expected(expected: list[dict[str, Any]], findings: list[Finding]) -> None:
    by_id = _by_id(expected, findings)
    for entry in expected:
        finding = by_id[entry["id"]]
        assert finding.coverage_status == finding.status == entry["coverage"], entry["id"]
        for want in entry["columns"]:
            (column,) = [
                c
                for c in finding.columns
                if (c.column, c.relation, c.role)
                == (want["column"], want["relation"], want["role"])
            ]
            assert column.coverage is not None
            got: dict[str, str] = {"status": column.coverage.status}
            tests = column.coverage.tests()
            if "test" in want["coverage"]:
                got |= {"test": tests[0].name, "node": tests[0].node}
            assert got == want["coverage"], (entry["id"], want["column"])


def test_every_status_variant_is_planted(expected: list[dict[str, Any]]) -> None:
    assert {e["coverage"] for e in expected} == {
        "covered",
        "weakly_covered",
        "partially_covered",
        "missing",
    }


def _column(finding: Finding, role: str) -> Any:
    (column,) = [c for c in finding.columns if c.role == role]
    return column.coverage


def test_test_in_the_middle_of_the_path_stops_the_walk(
    expected: list[dict[str, Any]], findings: list[Finding]
) -> None:
    by_id = _by_id(expected, findings)
    # U01: stg_customers has a not_null test, and so does the source above it.
    (path,) = _column(by_id["U01"], "key_right").paths
    assert path.test.node == FX + "stg_customers"
    assert path.path == (FX + "fct_orders", FX + "stg_customers")
    assert SRC + "customers" not in path.path
    # The lineage origin is still the source; coverage just does not walk that far.
    assert path.origin.node == SRC + "customers"
    # U04 (case 2): unique on stg_customers, also above it on the source.
    (path,) = _column(by_id["U04"], "one_side_key").paths
    assert path.path == (FX + "fct_orders", FX + "stg_customers")


def test_test_at_the_source(expected: list[dict[str, Any]], findings: list[Finding]) -> None:
    (path,) = _column(_by_id(expected, findings)["U18"], "key_right").paths
    assert (path.status, path.test.node) == ("covered", SRC + "shipments")
    assert path.path[-1] == path.origin.node == SRC + "shipments"


def test_downstream_and_singular_tests_do_not_count(
    expected: list[dict[str, Any]], findings: list[Finding], artifacts: Artifacts
) -> None:
    # fct_orders.customer_id has a not_null test (downstream of U01 and U15, which read
    # int_orders_enriched.customer_id); stg_orders.customer_id has a singular test.
    assert artifacts.tests.for_column(FX + "fct_orders", "customer_id")
    assert not artifacts.tests.for_column(FX + "stg_orders", "customer_id")
    by_id = _by_id(expected, findings)
    assert _column(by_id["U01"], "key_left").status == "missing"
    assert _column(by_id["U15"], "partition").status == "missing"


def test_custom_generic_test_in_config_turns_missing_into_covered(
    expected: list[dict[str, Any]], detected: list[Finding], artifacts: Artifacts
) -> None:
    config = TripwireConfig(not_null_tests={"not_null": "column_name", "is_present": "column_name"})
    findings = Coverage(artifacts.tests, config, artifacts.dialect).apply(detected)
    finding = _by_id(expected, findings)["U17"]
    assert finding.status == "covered"
    assert (finding.test_name, finding.test_node) == ("is_present", FX + "int_customers_keyed")


def test_scan_prints_coverage(target_dir: Path, tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--exceptions",
            str(tmp_path / "none.yml"),
        ],
    )
    assert result.exit_code == 1, result.output
    assert (
        "Status: 16 failing (10 missing, 6 partially_covered, 0 exception_expired),"
        " 1 weakly_covered, 4 covered, 0 exception, 0 exception_orphaned" in result.stdout
    )
    assert "covered: not_null on stg_orders.order_id" in result.stdout
    assert "weakly_covered: unique on shipment_labels.tracking_number (where)" in result.stdout
    assert (
        "missing [covered: IS NOT NULL filter on stg_payments.order_id; missing]" in result.stdout
    )
