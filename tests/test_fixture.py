"""Checks that the fixture dbt project and expected_findings.yml stay consistent."""

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

CASES = {1, 2, 5, 13, 17, 21, 22, 44, 58}
ORIGIN_KINDS = {"source", "computed", "outer_join", "guarded_by_filter"}


def _load_expected(fixture_dir: Path) -> dict[str, Any]:
    with (fixture_dir / "expected_findings.yml").open() as f:
        data: dict[str, Any] = yaml.safe_load(f)
    return data


def _normalize(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip().lower()


@pytest.fixture(scope="module")
def expected(fixture_dir: Path) -> dict[str, Any]:
    return _load_expected(fixture_dir)


@pytest.fixture(scope="module")
def manifest(target_dir: Path) -> dict[str, Any]:
    with (target_dir / "manifest.json").open() as f:
        data: dict[str, Any] = json.load(f)
    return data


def test_every_case_has_unsafe_and_safe_example(expected: dict[str, Any]) -> None:
    assert set(expected["cases"]) == CASES
    unsafe = {f["case"] for f in expected["findings"]}
    safe = {f["case"] for f in expected["must_not_report"]}
    assert unsafe == CASES, f"cases without an unsafe example: {CASES - unsafe}"
    assert safe == CASES, f"cases without a safe example: {CASES - safe}"


def test_ids_are_unique(expected: dict[str, Any]) -> None:
    ids = [f["id"] for f in expected["findings"] + expected["must_not_report"]]
    duplicates = [i for i, n in Counter(ids).items() if n > 1]
    assert not duplicates


def test_findings_are_well_formed(expected: dict[str, Any]) -> None:
    for finding in expected["findings"]:
        assert finding["columns"], finding["id"]
        for column in finding["columns"]:
            assert {"column", "relation", "role", "origins"} <= column.keys(), finding["id"]
            assert column["origins"], finding["id"]
            for origin in column["origins"]:
                assert origin["kind"] in ORIGIN_KINDS, finding["id"]
                assert origin["path"][0] == finding["model"], finding["id"]
                assert origin["path"][-1] == origin["node"], finding["id"]
    for safe in expected["must_not_report"]:
        assert safe["why"], safe["id"]


def test_every_model_has_compiled_code(manifest: dict[str, Any]) -> None:
    models = [n for n in manifest["nodes"].values() if n["resource_type"] == "model"]
    assert models
    missing = [n["unique_id"] for n in models if not n.get("compiled_code")]
    assert not missing


def test_catalog_exists(target_dir: Path) -> None:
    with (target_dir / "catalog.json").open() as f:
        catalog = json.load(f)
    assert catalog["nodes"]
    assert catalog["sources"]


def test_expected_nodes_exist(expected: dict[str, Any], manifest: dict[str, Any]) -> None:
    known = set(manifest["nodes"]) | set(manifest["sources"])
    referenced: set[str] = set()
    for finding in expected["findings"]:
        referenced.add(finding["model"])
        for column in finding["columns"]:
            referenced.add(column["relation"])
            for origin in column["origins"]:
                referenced.add(origin["node"])
                referenced.update(origin["path"])
    for safe in expected["must_not_report"]:
        referenced.add(safe["model"])
    assert referenced - known == set()


def test_snippets_occur_in_compiled_code(
    expected: dict[str, Any], manifest: dict[str, Any]
) -> None:
    for entry in expected["findings"] + expected["must_not_report"]:
        code = _normalize(manifest["nodes"][entry["model"]]["compiled_code"])
        assert _normalize(entry["snippet"]) in code, f"{entry['id']}: snippet not in model SQL"
