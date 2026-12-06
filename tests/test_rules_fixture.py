"""Phases 2-4: findings on the fixture match expected_findings.yml (case 2 profiled, origins)."""

import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tripwire.artifacts import load_artifacts
from tripwire.cardinality import Cardinality
from tripwire.lineage import Lineage
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.profile import DuckDBBackend, Profiler, duckdb_path_from_profile
from tripwire.rules import Finding, detect_models

EXACT_CASES = {1, 2, 5, 13, 17, 21, 22, 44, 58}

Key = tuple[str, int, frozenset[tuple[str, str, str]]]


@pytest.fixture(scope="module")
def expected(fixture_dir: Path) -> dict[str, Any]:
    with (fixture_dir / "expected_findings.yml").open() as f:
        data: dict[str, Any] = yaml.safe_load(f)
    return data


Scan = tuple[list[Finding], Counter[str]]


def _scan(target_dir: Path, profiler: Profiler | None, lineage: Lineage | None = None) -> Scan:
    artifacts = load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")
    result = parse_artifacts(artifacts)
    if lineage is None:
        lineage = Lineage.from_artifacts(
            artifacts, result.parsed, not_analyzable=result.not_analyzable
        )
    stats: Counter[str] = Counter()
    findings = detect_models(
        result.parsed,
        artifacts.relations,
        make_schema(artifacts.schema, artifacts.dialect),
        artifacts.dialect,
        semantics="snowflake",
        cardinality=Cardinality.from_artifacts(artifacts, result.parsed, profiler=profiler),
        lineage=lineage,
        stats=stats,
    )
    return findings, stats


@pytest.fixture(scope="module")
def scan(target_dir: Path, fixture_dir: Path) -> Iterator[Scan]:
    """The scan as `tripwire scan` runs it: profiled on the DuckDB file of the dbt target."""
    profiler = Profiler(DuckDBBackend(duckdb_path_from_profile(fixture_dir)), "duckdb")
    try:
        yield _scan(target_dir, profiler)
    finally:
        profiler.close()


@pytest.fixture(scope="module")
def findings(scan: Scan) -> list[Finding]:
    return scan[0]


def _key(finding: Finding) -> Key:
    columns = frozenset((c.column, c.relation, c.role) for c in finding.columns)
    return (finding.model, finding.case, columns)


def _expected_key(entry: dict[str, Any]) -> Key:
    columns = frozenset((c["column"], c["relation"], c["role"]) for c in entry["columns"])
    return (entry["model"], entry["case"], columns)


def test_findings_match_expected(expected: dict[str, Any], findings: list[Finding]) -> None:
    want = Counter(_expected_key(e) for e in expected["findings"] if e["case"] in EXACT_CASES)
    got = Counter(_key(f) for f in findings if f.case in EXACT_CASES)
    missing = want - got
    extra = got - want
    assert not missing and not extra, f"missing: {missing}\nextra: {extra}"


def test_must_not_report_entries_are_absent(
    expected: dict[str, Any], findings: list[Finding]
) -> None:
    for safe in expected["must_not_report"]:
        if safe["case"] not in EXACT_CASES:
            continue
        snippet = " ".join(safe["snippet"].lower().split())
        for finding in findings:
            if finding.model == safe["model"] and finding.case == safe["case"]:
                assert snippet not in " ".join(finding.snippet.lower().split()), safe["id"]


def test_concat_carries_dialect_note(expected: dict[str, Any], findings: list[Finding]) -> None:
    notes = {e["id"]: e.get("note", "") for e in expected["findings"] if e["case"] == 44}
    assert sorted(notes.values()) == sorted(f.note for f in findings if f.case == 44)


def test_case_2_side_and_evidence_match_expected(
    expected: dict[str, Any], findings: list[Finding]
) -> None:
    want = {
        _expected_key(e): (e["one_side"], e["evidence"])
        for e in expected["findings"]
        if e["case"] == 2
    }
    got = {_key(f): (f.one_side, f.evidence) for f in findings if f.case == 2}
    assert got == want


def test_case_2_one_to_many_reports_only_the_orders_side(findings: list[Finding]) -> None:
    (finding,) = [
        f
        for f in findings
        if f.case == 2 and f.model == "model.tripwire_fixture.fct_order_payments"
    ]
    assert [(c.column, c.relation) for c in finding.columns] == [
        ("order_id", "model.tripwire_fixture.stg_orders")
    ]


def test_case_2_many_to_many_is_dropped_and_counted(findings: list[Finding], scan: Scan) -> None:
    pairs = "model.tripwire_fixture.fct_payment_refund_pairs"
    assert not [f for f in findings if f.case == 2 and f.model == pairs]
    assert scan[1]["many_to_many"] == 1
    assert scan[1]["one_side"] == 5
    assert scan[1]["not_profiled"] == 0


def _case_2(findings: list[Finding], model: str) -> Finding:
    (finding,) = [
        f for f in findings if f.case == 2 and f.model == f"model.tripwire_fixture.{model}"
    ]
    return finding


def test_case_2_dup_ratio_and_note_match_expected(
    expected: dict[str, Any], findings: list[Finding]
) -> None:
    by_key = {_key(f): f for f in findings if f.case == 2}
    for entry in expected["findings"]:
        if entry["case"] != 2:
            continue
        finding = by_key[_expected_key(entry)]
        want = entry["dup_ratio"]
        assert finding.left_dup_ratio == pytest.approx(want["left"], abs=1e-4), entry["id"]
        assert finding.right_dup_ratio == pytest.approx(want["right"], abs=1e-4), entry["id"]
        assert finding.profiled, entry["id"]
        if "note_contains" in entry:
            assert entry["note_contains"] in finding.note, entry["id"]


def test_case_2_under_one_percent_is_one_above_is_many(findings: list[Finding]) -> None:
    # shipments.shipment_id: 0.5% duplicated keys and no test -> "one".
    events = _case_2(findings, "fct_shipment_events")
    assert events.one_side == "right"
    assert events.right_dup_ratio == pytest.approx(1 / 200)
    # shipments.tracking_number: 1.52% duplicated keys, a unique test -> "many" anyway.
    labels = _case_2(findings, "fct_shipment_labels")
    assert labels.one_side == "right"
    assert labels.left_dup_ratio == pytest.approx(3 / 198)
    assert [c.relation for c in labels.columns] == ["source.tripwire_fixture.shop.shipment_labels"]


def test_case_2_without_profile_uses_the_fallback(target_dir: Path) -> None:
    findings, stats = _scan(target_dir, None)
    # No test and no SQL shape on shipments.shipment_id: no "one" side without data.
    assert not [f for f in findings if f.case == 2 and f.model.endswith("fct_shipment_events")]
    # The (contradicted) unique test now decides, marked as not profiled.
    labels = _case_2(findings, "fct_shipment_labels")
    assert (labels.one_side, labels.evidence, labels.profiled) == ("left", "fallback_tested", False)
    assert "not profiled" in labels.note
    assert stats["not_profiled"] == stats["one_side"] == 4


def test_fixture_has_no_tripwire_meta(target_dir: Path) -> None:
    manifest = json.loads((target_dir / "manifest.json").read_text())
    for section in ("nodes", "sources"):
        for node in manifest[section].values():
            meta = {**(node.get("meta") or {}), **((node.get("config") or {}).get("meta") or {})}
            assert "tripwire" not in meta, node["unique_id"]


# ------------------------------------------------------------------------- Phase 4: origins

OriginKey = tuple[str, str, str, tuple[str, ...]]


def _origins(finding: Finding) -> dict[tuple[str, str, str], set[OriginKey]]:
    return {
        (c.column, c.relation, c.role): {(o.node, o.column, o.kind, o.path) for o in c.origins}
        for c in finding.columns
    }


def test_origins_match_expected(expected: dict[str, Any], findings: list[Finding]) -> None:
    by_key = {_key(f): f for f in findings}
    for entry in expected["findings"]:
        got = _origins(by_key[_expected_key(entry)])
        for column in entry["columns"]:
            want = {
                (o["node"], o["column"], o["kind"], tuple(o["path"])) for o in column["origins"]
            }
            assert got[(column["column"], column["relation"], column["role"])] == want, (
                entry["id"],
                column["column"],
            )


def test_every_finding_column_has_an_origin(findings: list[Finding]) -> None:
    for finding in findings:
        for column in finding.columns:
            assert column.origins, (finding.model, finding.case, column.column)
            for origin in column.origins:
                assert origin.path[0] == finding.model
                assert origin.path[-1] == origin.node


def test_second_scan_uses_the_lineage_cache(target_dir: Path) -> None:
    artifacts = load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")
    result = parse_artifacts(artifacts)
    lineage = Lineage.from_artifacts(artifacts, result.parsed)
    first, _ = _scan(target_dir, None, lineage)
    steps = lineage.stats["node_steps"]
    hits = lineage.stats["cache_hits"]
    assert steps > 0
    second, _ = _scan(target_dir, None, lineage)
    # Every upstream (node, column) step of the second scan is answered from the memo.
    assert lineage.stats["node_steps"] == steps
    assert lineage.stats["cache_hits"] > hits
    assert [_origins(f) for f in first] == [_origins(f) for f in second]
