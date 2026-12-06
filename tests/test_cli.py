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
    assert result.exit_code == 0, result.output
    assert "Parsed: 15" in result.stdout
    assert "Not analyzable: 1" in result.stdout
    assert "model.tripwire_fixture.py_order_counts: python model" in result.stdout
    assert "Findings: 18" in result.stdout
    assert "CASE  MODEL" in result.stdout
    assert "fct_order_payments            payment_method  filtered_right" in result.stdout


def test_scan_missing_manifest_exits_2(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        ["scan", "--manifest", str(tmp_path / "m.json"), "--catalog", str(tmp_path / "c.json")],
    )
    assert result.exit_code == 2
