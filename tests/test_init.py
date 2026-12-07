"""Phase 8: `tripwire init`, artifact checks and `semantics`."""

import json
import shutil
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.artifacts import ArtifactError, check_catalog, check_manifest_version
from tripwire.cli import app
from tripwire.config import load_config
from tripwire.init import (
    EXCEPTIONS_TEMPLATE,
    DbtProject,
    Detection,
    InitError,
    detect,
    init_project,
    render_workflow,
)

V12 = "https://schemas.getdbt.com/dbt/manifest/v12.json"


def _project(
    tmp: Path,
    adapter: str | None = "duckdb",
    outputs: dict[str, str] | None = None,
    version: str = V12,
) -> Path:
    (tmp / "dbt_project.yml").write_text("name: shop\nprofile: shop\n")
    if outputs is not None:
        profile = {
            "shop": {
                "target": next(iter(outputs)),
                "outputs": {name: {"type": kind} for name, kind in outputs.items()},
            }
        }
        (tmp / "profiles.yml").write_text(yaml.safe_dump(profile))
    if adapter is not None:
        (tmp / "target").mkdir()
        metadata = {"dbt_schema_version": version, "adapter_type": adapter}
        (tmp / "target" / "manifest.json").write_text(json.dumps({"metadata": metadata}))
    return tmp


# ------------------------------------------------------------------ detection


def test_detect_kinds() -> None:
    assert detect("duckdb", {"dev": "duckdb"}).semantics == "duckdb"
    assert detect("snowflake", {}).kind == "snowflake"
    dual = detect("duckdb", {"dev": "duckdb", "prod": "snowflake"})
    assert (dual.kind, dual.dialect, dual.semantics) == ("dual", "duckdb", "snowflake")
    other = detect("postgres", {})
    assert other.kind == "other" and other.semantics == "snowflake" and other.notes
    assert detect("duckdb", {}, semantics="snowflake").semantics == "snowflake"
    assert detect(None, {}, dialect="snowflake").kind == "snowflake"
    with pytest.raises(InitError):
        detect(None, {})


def test_init_duckdb_project(tmp_path: Path) -> None:
    project = _project(tmp_path, "duckdb", {"dev": "duckdb"})
    result = init_project(project, today=date(2026, 12, 7))
    config = yaml.safe_load((project / "tripwire.yml").read_text())
    assert config["dialect"] == "duckdb" and config["semantics"] == "duckdb"
    assert (project / "tripwire_exceptions.yml").read_text() == EXCEPTIONS_TEMPLATE
    assert len(result.written) == 2
    # The written config is valid for the scan.
    assert load_config(project / "tripwire.yml").semantics == "duckdb"


def test_init_dual_project_leaves_dialect_to_the_manifest(tmp_path: Path) -> None:
    project = _project(tmp_path, "duckdb", {"dev": "duckdb", "prod": "snowflake"})
    init_project(project)
    config = yaml.safe_load((project / "tripwire.yml").read_text())
    assert "dialect" not in config
    assert config["semantics"] == "snowflake"


def test_init_keeps_existing_files(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "tripwire.yml").write_text("semantics: snowflake\n")
    (project / "tripwire_exceptions.yml").write_text("exceptions:\n")
    result = init_project(project)
    assert result.written == [] and len(result.kept) == 2
    result = init_project(project, force=True)
    assert result.written == [project / "tripwire.yml"]
    assert (project / "tripwire_exceptions.yml").read_text() == "exceptions:\n"


def test_init_errors(tmp_path: Path) -> None:
    with pytest.raises(InitError, match=r"dbt_project\.yml"):
        init_project(tmp_path)
    project = _project(tmp_path, adapter=None)
    with pytest.raises(InitError, match="dbt compile"):
        init_project(project)
    assert init_project(project, dialect="duckdb").detection.kind == "duckdb"


def test_init_cli_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "new").mkdir()
    (tmp_path / "old").mkdir()
    project = _project(tmp_path / "new")
    result = CliRunner().invoke(app, ["init", "--project-dir", str(project)])
    assert result.exit_code == 0, result.output
    assert "Dialect: duckdb" in result.output
    old = _project(tmp_path / "old", version=V12.replace("v12", "v9"))
    result = CliRunner().invoke(app, ["init", "--project-dir", str(old)])
    assert result.exit_code == 2
    assert "not supported" in result.output


def test_baseline_appends_to_init_exceptions_file(tmp_path: Path) -> None:
    from tripwire.exceptions import write_baseline

    path = tmp_path / "tripwire_exceptions.yml"
    path.write_text(EXCEPTIONS_TEMPLATE)
    entry = {"case": 1, "model": "fct_orders", "reason": "baseline"}
    write_baseline(path, [entry])
    text = path.read_text()
    assert text.startswith(EXCEPTIONS_TEMPLATE)
    assert yaml.safe_load(text)["exceptions"] == [entry]


# ------------------------------------------------------------------ CI templates


@pytest.mark.parametrize(
    ("adapter", "outputs", "jobs"),
    [
        ("duckdb", {"dev": "duckdb"}, ["tripwire"]),
        ("snowflake", {"dev": "snowflake"}, ["tripwire"]),
        (
            "duckdb",
            {"dev": "duckdb", "prod": "snowflake"},
            ["tripwire-duckdb", "tripwire-snowflake"],
        ),
    ],
)
def test_workflows_are_valid(
    tmp_path: Path, adapter: str, outputs: dict[str, str], jobs: list[str]
) -> None:
    project = tmp_path / "dbt"
    project.mkdir()
    (tmp_path / "uv.lock").write_text("")
    (project / "profiles.yml").write_text("shop: {}\n")  # committed with the project
    detection = detect(adapter, outputs)
    text = render_workflow(detection, DbtProject(project, "shop", "shop", "target"), tmp_path)
    assert "@@" not in text
    data: dict[Any, Any] = yaml.safe_load(text)
    assert list(data["jobs"]) == jobs
    for job in data["jobs"].values():
        assert job["defaults"]["run"]["working-directory"] == "dbt"
        runs = " ".join(step.get("run", "") for step in job["steps"])
        assert "uv run tripwire scan" in runs and "uv sync --locked" in runs
        assert "dbt run --empty" in runs and "dbt compile --full-refresh" in runs
    if adapter == "duckdb":
        # profiles.yml in the repository: its DuckDB target is used.
        assert "--target dev" in text and "type: duckdb" not in text
    if "snowflake" in outputs.values():
        assert "${{ secrets.SNOWFLAKE_PRIVATE_KEY }}" in text
        assert "{{ env_var('SNOWFLAKE_ACCOUNT') }}" in text


def test_workflow_for_other_dialect_is_refused(tmp_path: Path) -> None:
    detection = Detection("postgres", "snowflake", "other")
    with pytest.raises(InitError):
        render_workflow(detection, DbtProject(tmp_path, "shop", "shop", "target"), tmp_path)


def test_init_ci_writes_workflow_without_profiles(tmp_path: Path) -> None:
    project = _project(tmp_path)  # no profiles.yml in the repo: a CI profile is generated
    init_project(project, ci="github")
    text = (tmp_path / ".github" / "workflows" / "tripwire.yml").read_text()
    assert "type: duckdb" in text and "pip install -r requirements.txt" in text
    yaml.safe_load(text)


# ------------------------------------------------------------------ artifact checks


def test_manifest_version_check(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    check_manifest_version({"dbt_schema_version": V12}, path)
    check_manifest_version({}, path)
    with pytest.raises(ArtifactError, match="upgrade dbt-core"):
        check_manifest_version({"dbt_schema_version": V12.replace("12", "9")}, path)
    with pytest.raises(ArtifactError, match="upgrade dbt-tripwire"):
        check_manifest_version({"dbt_schema_version": V12.replace("12", "13")}, path)


def _manifest(generated_at: str) -> dict[str, Any]:
    def node(name: str, materialized: str) -> dict[str, Any]:
        return {"resource_type": "model", "config": {"materialized": materialized}, "name": name}

    return {
        "metadata": {"generated_at": generated_at},
        "nodes": {
            "model.p.a": node("a", "table"),
            "model.p.b": node("b", "view"),
            "model.p.e": node("e", "ephemeral"),
        },
    }


def test_catalog_check(tmp_path: Path) -> None:
    m, c = tmp_path / "manifest.json", tmp_path / "catalog.json"
    manifest = _manifest("2026-12-07T10:00:00Z")
    full = {
        "metadata": {"generated_at": "2026-12-07T09:00:00Z"},
        "nodes": {"model.p.a": {}, "model.p.b": {}},
    }
    # Older but complete (docs generate, then compile): fine; ephemeral models need no entry.
    assert check_catalog(manifest, full, m, c) == []
    partial: dict[str, Any] = {
        "metadata": {"generated_at": "2026-12-07T09:00:00Z"},
        "nodes": {"model.p.a": {}},
    }
    with pytest.raises(ArtifactError, match=r"older than .* misses 1 .*docs generate"):
        check_catalog(manifest, partial, m, c)
    partial["metadata"]["generated_at"] = "2026-12-07T11:00:00Z"
    warnings = check_catalog(manifest, partial, m, c)
    assert len(warnings) == 1 and "b" in warnings[0]


def test_scan_missing_catalog_exits_2(target_dir: Path, tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(tmp_path / "c.json"),
        ],
    )
    assert result.exit_code == 2
    assert "not found" in result.output and "dbt docs generate" in result.output


def test_scan_unsupported_manifest_exits_2(target_dir: Path, tmp_path: Path) -> None:
    data = json.loads((target_dir / "manifest.json").read_text())
    data["metadata"]["dbt_schema_version"] = V12.replace("12", "11")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(data))
    shutil.copy(target_dir / "catalog.json", tmp_path / "catalog.json")
    result = CliRunner().invoke(
        app, ["scan", "--manifest", str(manifest), "--catalog", str(tmp_path / "catalog.json")]
    )
    assert result.exit_code == 2
    assert "manifest schema" in result.output and "not supported" in result.output


# ------------------------------------------------------------------ semantics on the fixture


def _case44(target_dir: Path, *extra: str) -> list[str]:
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--no-profile",
            "--fail-on",
            "none",
            "--out",
            "/dev/null",
            *extra,
        ],
    )
    assert result.exit_code == 0, result.output
    return [line for line in result.output.splitlines() if line.startswith("44 ")]


def test_semantics_decides_concat(target_dir: Path, tmp_path: Path) -> None:
    snowflake = _case44(target_dir, "--semantics", "snowflake")
    duckdb = _case44(target_dir, "--semantics", "duckdb")
    assert any("concat" in row.lower() for row in snowflake)
    assert not any("concat(" in row.lower() for row in duckdb)
    assert len(duckdb) < len(snowflake)
    # The same through tripwire.yml.
    config = tmp_path / "tripwire.yml"
    config.write_text("semantics: duckdb\n")
    assert _case44(target_dir, "--config", str(config)) == duckdb
