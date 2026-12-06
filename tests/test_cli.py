import re
from pathlib import Path

from typer.testing import CliRunner

from tripwire import __version__
from tripwire.cli import app


def test_version() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def test_scan_reports_parsed_and_not_analyzable(target_dir: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--dialect",
            "duckdb",
        ],
    )
    # The fixture's planted findings fail the scan.
    assert result.exit_code == 1, result.output
    assert "Parsed: 17" in result.stdout
    assert "Not analyzable: 1" in result.stdout
    assert "model.tripwire_fixture.py_order_counts: python model" in result.stdout
    # The profile is on by default and finds the DuckDB file through the dbt profile.
    assert "Profile: duckdb " in result.stdout and "fixture.duckdb" in result.stdout
    assert "Joins: 5 with a one side (0 not profiled), 1 many_to_many" in result.stdout
    assert "Profile queries: 5" in result.stdout
    assert "Findings: 21" in result.stdout
    assert "CASE  MODEL" in result.stdout
    assert re.search(r"fct_order_payments\s+payment_method\s+filtered_right", result.stdout)
    # Phase 4: origin of each finding column; a UNION ALL lists one origin per branch.
    # 32 finding columns, plus case 5's right join key (Phase 6, for `relationships`).
    assert re.search(
        r"Lineage: 33 columns traced, \d+ upstream steps \(\d+ cached\)", result.stdout
    )
    assert "outer_join fct_order_payments.payment_amount" in result.stdout
    assert "guarded_by_filter stg_payments.order_id, source refunds.order_id" in result.stdout


def test_scan_missing_manifest_exits_2(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        ["scan", "--manifest", str(tmp_path / "m.json"), "--catalog", str(tmp_path / "c.json")],
    )
    assert result.exit_code == 2


def test_scan_invalid_config_exits_2(target_dir: Path, tmp_path: Path) -> None:
    config = tmp_path / "tripwire.yml"
    config.write_text("almost_unique_max_dup_ratio: 2\n")
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--config",
            str(config),
        ],
    )
    assert result.exit_code == 2
    assert "almost_unique_max_dup_ratio" in result.output


def _scan_args(target_dir: Path) -> list[str]:
    return [
        "scan",
        "--manifest",
        str(target_dir / "manifest.json"),
        "--catalog",
        str(target_dir / "catalog.json"),
    ]


def test_scan_no_profile(target_dir: Path) -> None:
    result = CliRunner().invoke(app, [*_scan_args(target_dir), "--no-profile"])
    assert result.exit_code == 1, result.output
    assert "Profile: off (--no-profile)" in result.stdout
    assert "Joins: 4 with a one side (4 not profiled), 2 many_to_many" in result.stdout
    assert "not profiled" in result.stdout


def test_scan_with_profile_db(target_dir: Path, fixture_dir: Path) -> None:
    args = [*_scan_args(target_dir), "--profile-db", str(fixture_dir / "fixture.duckdb")]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1, result.output
    assert "Joins: 5 with a one side (0 not profiled), 1 many_to_many" in result.stdout


def test_scan_profile_unavailable_falls_back(target_dir: Path, tmp_path: Path) -> None:
    # A project dir without dbt_project.yml: the scan goes on with tests and SQL shape.
    args = [*_scan_args(target_dir), "--project-dir", str(tmp_path)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1, result.output
    assert "Profile: unavailable (" in result.stdout
    assert "Joins: 4 with a one side (4 not profiled), 2 many_to_many" in result.stdout
