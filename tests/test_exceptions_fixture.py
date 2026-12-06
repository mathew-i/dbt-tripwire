"""Phase 5 on the fixture: baseline, then scans after planting and fixing expressions.

Changed SQL is simulated by editing `compiled_code` in a copy of manifest.json, which is what
`dbt compile` would write; the catalog and the profile stay those of the fixture.
"""

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.cli import app

ENRICHED = "model.tripwire_fixture.int_orders_enriched"
UNSAFE_21 = "order_amount + shipping_fee as gross_amount,"


def _run(
    command: str,
    manifest: Path,
    catalog: Path,
    project: Path,
    exceptions: Path,
    exit_code: int = 0,
) -> str:
    result = CliRunner().invoke(
        app,
        [
            command,
            "--manifest",
            str(manifest),
            "--catalog",
            str(catalog),
            "--project-dir",
            str(project),
            "--exceptions",
            str(exceptions),
        ],
    )
    assert result.exit_code == exit_code, result.output
    return result.stdout


_KEYS = (
    "failing",
    "missing",
    "partially_covered",
    "exception_expired",
    "weakly_covered",
    "covered",
    "exception",
    "exception_orphaned",
)


def _status(output: str) -> dict[str, int]:
    match = re.search(
        r"Status: (\d+) failing \((\d+) missing, (\d+) partially_covered,"
        r" (\d+) exception_expired\), (\d+) weakly_covered, (\d+) covered, (\d+) exception,"
        r" (\d+) exception_orphaned",
        output,
    )
    assert match, output
    return dict(zip(_KEYS, map(int, match.groups()), strict=True))


def _counts(**nonzero: int) -> dict[str, int]:
    # Not failing on the unmodified fixture, so never baselined: 1 weakly_covered, 4 covered.
    return {**dict.fromkeys(_KEYS, 0), "weakly_covered": 1, "covered": 4, **nonzero}


@pytest.fixture
def baselined(target_dir: Path, fixture_dir: Path, tmp_path: Path) -> Path:
    """An exceptions file with the baseline of the unmodified fixture."""
    exceptions = tmp_path / "tripwire_exceptions.yml"
    output = _run(
        "baseline",
        target_dir / "manifest.json",
        target_dir / "catalog.json",
        fixture_dir,
        exceptions,
    )
    # Only failing findings (missing, partially_covered) are baselined: 16 of 21.
    assert "Baseline: 16 exceptions added" in output
    return exceptions


def _edited_manifest(target_dir: Path, tmp_path: Path, old: str, new: str) -> Path:
    manifest = json.loads((target_dir / "manifest.json").read_text())
    node = manifest["nodes"][ENRICHED]
    assert old in node["compiled_code"]
    node["compiled_code"] = node["compiled_code"].replace(old, new, 1)
    path = tmp_path / "target" / "manifest.json"
    path.parent.mkdir()
    path.write_text(json.dumps(manifest))
    return path


def test_scan_after_baseline_has_no_failing_findings(
    baselined: Path, target_dir: Path, fixture_dir: Path
) -> None:
    entries = yaml.safe_load(baselined.read_text())["exceptions"]
    assert len(entries) == 16
    assert all(
        e["reason"].startswith("baseline 20") and len(e["fingerprint"]) == 8 for e in entries
    )
    output = _run(
        "scan", target_dir / "manifest.json", target_dir / "catalog.json", fixture_dir, baselined
    )
    assert _status(output) == _counts(exception=16)
    # A second baseline adds nothing.
    output = _run(
        "baseline",
        target_dir / "manifest.json",
        target_dir / "catalog.json",
        fixture_dir,
        baselined,
    )
    assert "Baseline: 0 exceptions added" in output
    assert len(yaml.safe_load(baselined.read_text())["exceptions"]) == 16


def test_new_unsafe_expression_after_baseline_is_the_only_failing_one(
    baselined: Path, target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    # Same model and case as a baselined finding (U10), but a new expression.
    manifest = _edited_manifest(
        target_dir, tmp_path, "select\n", "select\n    shipping_fee + discount as planted_total,\n"
    )
    output = _run("scan", manifest, target_dir / "catalog.json", fixture_dir, baselined, 1)
    # shipping_fee has a (disabled) test, discount none: partially_covered.
    assert _status(output) == _counts(failing=1, partially_covered=1, exception=16)
    failing = [
        line
        for line in output.splitlines()
        if re.search(r"\spartially_covered\s", line) and not line.startswith("CASE ")
    ]
    assert len(failing) == 2  # one row per column of the planted finding
    assert all(
        "int_orders_enriched" in r and "shipping_fee + stg_orders.discount" in r for r in failing
    )


def test_fixed_expression_leaves_an_orphaned_exception(
    baselined: Path, target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    manifest = _edited_manifest(
        target_dir,
        tmp_path,
        UNSAFE_21,
        "coalesce(order_amount, 0) + coalesce(shipping_fee, 0) as gross_amount,",
    )
    output = _run("scan", manifest, target_dir / "catalog.json", fixture_dir, baselined)
    assert _status(output) == _counts(exception=15, exception_orphaned=1)
    (orphan,) = [line for line in output.splitlines() if "exception_orphaned  " in line]
    assert "case 21 int_orders_enriched" in orphan
    assert f"{baselined}:" in orphan


def test_expired_exception_fails_again(
    baselined: Path, target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    data = yaml.safe_load(baselined.read_text())
    data["exceptions"][0]["expires"] = "2020-01-31"
    baselined.write_text(yaml.safe_dump(data, sort_keys=False))
    output = _run(
        "scan",
        target_dir / "manifest.json",
        target_dir / "catalog.json",
        fixture_dir,
        baselined,
        1,
    )
    status = _status(output)
    assert (status["failing"], status["exception_expired"], status["exception"]) == (1, 1, 15)


def test_default_exceptions_file_is_in_the_project_dir(
    target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    shutil.copytree(target_dir, project / "target")
    (project / "tripwire_exceptions.yml").write_text(
        "exceptions:\n  - case: 22\n    model: fct_orders\n    reason: computed upstream\n"
    )
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(project / "target" / "manifest.json"),
            "--catalog",
            str(project / "target" / "catalog.json"),
            "--no-profile",
        ],
    )
    assert result.exit_code == 1, result.output
    assert f"Exceptions: 1 (file: {project / 'tripwire_exceptions.yml'})" in result.stdout
    assert _status(result.stdout)["exception"] == 1


def test_invalid_exceptions_file_exits_2(
    target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    exceptions = tmp_path / "tripwire_exceptions.yml"
    exceptions.write_text("exceptions:\n  - case: 22\n    model: fct_orders\n")
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--exceptions",
            str(exceptions),
        ],
    )
    assert result.exit_code == 2
    assert f"{exceptions}:2: exceptions[0]: `reason` is required" in result.output
