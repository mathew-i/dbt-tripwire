"""Phase 2: rule findings on the fixture match expected_findings.yml."""

from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

from tripwire.artifacts import load_artifacts
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.rules import Finding, detect_models

# Case 2 is a stub until Phase 3 decides the "one" side; it is checked separately.
EXACT_CASES = {1, 5, 13, 17, 21, 22, 44, 58}

Key = tuple[str, int, frozenset[tuple[str, str, str]]]


@pytest.fixture(scope="module")
def expected(fixture_dir: Path) -> dict[str, Any]:
    with (fixture_dir / "expected_findings.yml").open() as f:
        data: dict[str, Any] = yaml.safe_load(f)
    return data


@pytest.fixture(scope="module")
def findings(target_dir: Path) -> list[Finding]:
    artifacts = load_artifacts(target_dir / "manifest.json", target_dir / "catalog.json")
    result = parse_artifacts(artifacts)
    return detect_models(
        result.parsed,
        artifacts.relations,
        make_schema(artifacts.schema, artifacts.dialect),
        artifacts.dialect,
        semantics="snowflake",
    )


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


def test_case_2_stub_reports_both_sides_of_each_expected_join(
    expected: dict[str, Any], findings: list[Finding]
) -> None:
    stub = [f for f in findings if f.case == 2]
    for entry in (e for e in expected["findings"] if e["case"] == 2):
        (want,) = entry["columns"]
        matches = [
            f
            for f in stub
            if f.model == entry["model"]
            and (want["column"], want["relation"]) in {(c.column, c.relation) for c in f.columns}
        ]
        assert len(matches) == 1, entry["id"]
        assert len(matches[0].columns) == 2, entry["id"]
