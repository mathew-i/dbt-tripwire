"""Phase 7: the CI gate (`make scan`) blocks only new problems.

CI scans the fixture against `ci/fixture_exceptions.yml`, the baseline of every planted
finding. A change to the SQL is simulated by editing `compiled_code` in a copy of
manifest.json, which is what `dbt compile` writes for the changed model.
"""

import json
from pathlib import Path

from typer.testing import CliRunner

from tripwire.cli import app

CI_EXCEPTIONS = Path(__file__).resolve().parent.parent / "ci" / "fixture_exceptions.yml"
ENRICHED = "model.tripwire_fixture.int_orders_enriched"
UNSAFE_21 = "order_amount + shipping_fee as gross_amount,"
FAIL_ON = "missing,partially_covered,exception_expired"


def _gate(manifest: Path, target_dir: Path, fixture_dir: Path) -> tuple[int, str]:
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(manifest),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--project-dir",
            str(fixture_dir),
            "--exceptions",
            str(CI_EXCEPTIONS),
            "--fail-on",
            FAIL_ON,
        ],
    )
    return result.exit_code, result.stdout


def _changed(target_dir: Path, tmp_path: Path, old: str, new: str) -> Path:
    manifest = json.loads((target_dir / "manifest.json").read_text())
    node = manifest["nodes"][ENRICHED]
    assert old in node["compiled_code"]
    node["compiled_code"] = node["compiled_code"].replace(old, new, 1)
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return path


def test_unmodified_fixture_passes(target_dir: Path, fixture_dir: Path) -> None:
    code, out = _gate(target_dir / "manifest.json", target_dir, fixture_dir)
    assert code == 0, out
    assert "Status: 0 failing" in out
    assert ", 0 exception_orphaned" in out  # the baseline is up to date


def test_formatting_only_change_passes(target_dir: Path, fixture_dir: Path, tmp_path: Path) -> None:
    manifest = json.loads((target_dir / "manifest.json").read_text())
    node = manifest["nodes"][ENRICHED]
    code = node["compiled_code"]
    # Other keyword and identifier case, other whitespace and line breaks.
    code = code.replace(UNSAFE_21, "ORDER_AMOUNT\n        +   Shipping_Fee  AS gross_amount,")
    code = code.replace("\n", "\n\n  ").replace("select", "SELECT")
    node["compiled_code"] = code
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    exit_code, out = _gate(path, target_dir, fixture_dir)
    assert exit_code == 0, out
    assert ", 0 exception_orphaned" in out


def test_new_unsafe_expression_fails(target_dir: Path, fixture_dir: Path, tmp_path: Path) -> None:
    path = _changed(
        target_dir, tmp_path, UNSAFE_21, UNSAFE_21 + "\n    order_amount - discount as planted,"
    )
    exit_code, out = _gate(path, target_dir, fixture_dir)
    assert exit_code == 1, out
    assert "Status: 1 failing (1 missing," in out
    assert "Result: FAIL" in out
