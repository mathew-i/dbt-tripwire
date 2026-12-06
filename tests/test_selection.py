"""Phase 7b: model selection (`--select`, `--exclude`, `--selector`, `--state`) via `dbt ls`."""

import csv
import hashlib
import io
import json
import shutil
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.artifacts import Node
from tripwire.cli import app
from tripwire.exceptions import ExceptionEntry, ExceptionSet, LoadedException, Matcher
from tripwire.selection import (
    SelectionArgs,
    SelectionError,
    changed_sql_files,
    dbt_ls_command,
    ephemeral_consumers,
    make_scope,
    parse_ls_output,
    select_models,
    split_selectors,
)

GOLDEN = Path(__file__).parent / "golden" / "fixture_report.csv"
FCT_ORDERS = "model.tripwire_fixture.fct_orders"
PKG = "model.tripwire_fixture."

# --------------------------------------------------------------------------------- units

LS_OUTPUT = """\
{"unique_id": "model.p.a", "resource_type": "model"}
22:00:00  some log line dbt printed anyway
{"unique_id": "seed.p.raw", "resource_type": "seed"}
{"unique_id": "model.p.b", "resource_type": "model"}
not json {
{"unique_id": "source.p.s.t", "resource_type": "source"}
"""


def test_parse_ls_output_keeps_only_models() -> None:
    assert parse_ls_output(LS_OUTPUT) == {"model.p.a", "model.p.b"}
    assert parse_ls_output("") == set()


def test_split_selectors() -> None:
    assert split_selectors(["+fct_orders tag:x", "path:models/marts"]) == (
        "+fct_orders",
        "tag:x",
        "path:models/marts",
    )
    assert split_selectors(None) == ()


def _fake_run(
    monkeypatch: pytest.MonkeyPatch, stdout: str, returncode: int = 0, stderr: str = ""
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        target = Path(command[command.index("--target-path") + 1])
        calls.append({"command": command, "target_exists": target.parent.exists(), **kwargs})
        return subprocess.CompletedProcess(command, returncode, stdout, stderr)

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/dbt")
    monkeypatch.setattr(subprocess, "run", run)
    return calls


def test_select_models_runs_dbt_ls_with_temporary_target_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _fake_run(monkeypatch, LS_OUTPUT)
    state = tmp_path / "state"
    state.mkdir()
    (state / "manifest.json").write_text("{}")
    project = tmp_path / "project"
    project.mkdir()

    ids = select_models(
        project,
        tmp_path / "profiles",
        "ci",
        select=["+fct_orders", "tag:x"],
        exclude=["stg_orders"],
        state=state,
    )

    assert ids == {"model.p.a", "model.p.b"}
    (call,) = calls
    command = call["command"]
    assert command[:2] == ["/usr/bin/dbt", "ls"]
    assert command[command.index("--resource-type") + 1] == "model"
    assert command[command.index("--output") + 1] == "json"
    assert command[command.index("--select") + 1 : command.index("--select") + 3] == [
        "+fct_orders",
        "tag:x",
    ]
    assert command[command.index("--exclude") + 1] == "stg_orders"
    assert command[command.index("--state") + 1] == str(state.resolve())
    assert command[command.index("--profiles-dir") + 1] == str((tmp_path / "profiles").resolve())
    assert command[command.index("--target") + 1] == "ci"
    # target-path and log-path live in a temporary directory, never the project's target/.
    target_path = Path(command[command.index("--target-path") + 1])
    log_path = Path(command[command.index("--log-path") + 1])
    assert not target_path.is_relative_to(project)
    assert target_path.parent == log_path.parent
    assert call["target_exists"]  # existed while dbt ran ...
    assert not target_path.parent.exists()  # ... and is cleaned up afterwards
    assert call["cwd"] == project


def test_select_models_without_profiles_dir_or_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _fake_run(monkeypatch, LS_OUTPUT)
    select_models(tmp_path, None, None, selector="nightly")
    command = calls[0]["command"]
    assert "--profiles-dir" not in command and "--target" not in command
    assert command[command.index("--selector") + 1] == "nightly"
    assert "--select" not in command


def test_select_models_dbt_error_shows_dbt_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_run(
        monkeypatch,
        "22:00:00  [ERROR]: Encountered an error:\nRuntime Error\n  'bad' is not a valid method",
        returncode=2,
        stderr="more detail",
    )
    with pytest.raises(SelectionError) as e:
        select_models(tmp_path, None, None, select=["bad:x"])
    assert "exit 2" in str(e.value)
    assert "'bad' is not a valid method" in str(e.value)
    assert "more detail" in str(e.value)


def test_select_models_dbt_not_on_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(SelectionError, match="not on PATH"):
        select_models(tmp_path, None, None, select=["a"])


def test_state_selector_without_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _fake_run(monkeypatch, "")
    with pytest.raises(SelectionError, match="needs --state"):
        select_models(tmp_path, None, None, select=["state:modified+"])
    with pytest.raises(SelectionError, match="needs --state"):
        select_models(tmp_path, None, None, select=["a"], exclude=["state:new"])
    with pytest.raises(SelectionError, match=r"no manifest\.json"):
        select_models(tmp_path, None, None, select=["state:modified"], state=tmp_path)
    assert calls == []


def test_dbt_ls_command_is_absolute(tmp_path: Path) -> None:
    command = dbt_ls_command(SelectionArgs(select=("a",), state=Path("rel")), tmp_path)
    assert Path(command[command.index("--state") + 1]).is_absolute()


def _node(uid: str, materialized: str = "view", depends_on: tuple[str, ...] = ()) -> Node:
    return Node(
        unique_id=uid,
        name=uid.rsplit(".", 1)[-1],
        resource_type=uid.split(".", 1)[0],
        relation_name=None,
        compiled_code="select 1",
        language="sql",
        depends_on=depends_on,
        config={"materialized": materialized},
    )


def test_make_scope_splits_known_and_unknown_ids() -> None:
    nodes = {n.unique_id: n for n in (_node("model.p.a"), _node("model.p.b"), _node("seed.p.s"))}
    scope = make_scope(
        SelectionArgs(select=("a+",)), {"model.p.a", "model.p.new", "seed.p.s"}, nodes
    )
    assert scope.selected == frozenset({"model.p.a"})
    assert scope.unknown == ("model.p.new",)
    assert scope.total_models == 2
    assert scope.contains("model.p.a") and not scope.contains("model.p.b")
    json_ = scope.to_json()
    assert json_ is not None
    assert json_["select"] == ["a+"] and json_["selected_models"] == 1


def test_ephemeral_consumers_follow_ephemeral_chains() -> None:
    nodes = {
        n.unique_id: n
        for n in (
            _node("model.p.e1", "ephemeral"),
            _node("model.p.e2", "ephemeral", ("model.p.e1",)),
            _node("model.p.a", "table", ("model.p.e2",)),
            _node("model.p.b", "view", ("model.p.e1",)),
            _node("test.p.t", "test", ("model.p.e1",)),
        )
    }
    assert ephemeral_consumers("model.p.e1", nodes) == ["model.p.a", "model.p.b"]


def _loaded(model: str, case: int = 21) -> LoadedException:
    return LoadedException(ExceptionEntry(case=case, model=model, reason="r"), "file")


def test_matcher_orphans_only_entries_in_scope() -> None:
    entries = [_loaded("a"), _loaded("model.p.b"), _loaded("c")]
    names = {"model.p.a": "a", "model.p.b": "b", "model.p.c": "c"}
    full = Matcher(ExceptionSet(entries), "duckdb", names=names, today=date(2026, 1, 1))
    assert len(full.orphaned()) == 3
    scoped = Matcher(
        ExceptionSet(entries),
        "duckdb",
        names=names,
        today=date(2026, 1, 1),
        scope={"model.p.a", "model.p.b"},
    )
    assert [e.entry.model for e in scoped.orphaned()] == ["a", "model.p.b"]


# ------------------------------------------------------------------------------ fixture

requires_dbt = pytest.mark.skipif(shutil.which("dbt") is None, reason="dbt not on PATH")


def _invoke(command: str, target_dir: Path, *extra: str, exceptions: Path) -> Any:
    return CliRunner().invoke(
        app,
        [
            command,
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--exceptions",
            str(exceptions),
            *extra,
        ],
    )


def _rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


def _without_id(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """`finding_id` follows the report order, so it differs between scans; the rest not."""
    return [{k: v for k, v in r.items() if k != "finding_id"} for r in rows]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def fct_orders_scan(target_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    if shutil.which("dbt") is None:
        pytest.skip("dbt not on PATH")
    tmp = tmp_path_factory.mktemp("select")
    manifest_before = _sha(target_dir / "manifest.json")
    result = _invoke(
        "scan",
        target_dir,
        "--select",
        "fct_orders",
        "--out",
        str(tmp / "report.csv"),
        "--out",
        str(tmp / "report.json"),
        exceptions=tmp / "none.yml",
    )
    return {
        "result": result,
        "csv": (tmp / "report.csv").read_text(),
        "json": json.loads((tmp / "report.json").read_text()),
        "manifest_before": manifest_before,
        "manifest_after": _sha(target_dir / "manifest.json"),
    }


def test_select_rows_equal_full_scan_rows(fct_orders_scan: dict[str, Any]) -> None:
    result = fct_orders_scan["result"]
    assert result.exit_code == 1, result.output
    assert "Scope: 1 of 18 models (--select fct_orders)" in result.stdout
    # The not analyzable list and Parsed: still cover the whole project.
    assert "Parsed: 17" in result.stdout
    assert "Not analyzable: 1" in result.stdout
    assert "  0 of them selected" in result.stdout
    assert "Result: FAIL (--fail-on missing,partially_covered,exception_expired;" in (result.stdout)
    rows = _rows(fct_orders_scan["csv"])
    assert rows and {r["model"] for r in rows} == {"fct_orders"}
    golden = [r for r in _rows(GOLDEN.read_text()) if r["model"] == "fct_orders"]
    assert _without_id(rows) == _without_id(golden)


def test_select_still_sees_upstream_tests(fct_orders_scan: dict[str, Any]) -> None:
    """Tests on staging models upstream of fct_orders still cover its findings."""
    covered = [
        r
        for r in _rows(fct_orders_scan["csv"])
        if r["coverage_status"] == "covered" and r["test_node"] != FCT_ORDERS
    ]
    assert covered
    assert {r["test_node"] for r in covered} == {PKG + "stg_customers"}


def test_select_json_metadata(fct_orders_scan: dict[str, Any]) -> None:
    report = fct_orders_scan["json"]
    assert report["selection"] == {
        "select": ["fct_orders"],
        "exclude": [],
        "selector": None,
        "state": None,
        "changed_only": False,
        "selected_models": 1,
        "total_models": 18,
        "not_in_manifest": [],
    }
    assert report["counts"]["selected"] == 1
    assert {f["model"] for f in report["findings"]} == {FCT_ORDERS}


def test_select_leaves_manifest_untouched(fct_orders_scan: dict[str, Any]) -> None:
    assert fct_orders_scan["manifest_before"] == fct_orders_scan["manifest_after"]


def test_full_scan_has_no_selection(target_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    result = _invoke("scan", target_dir, "--out", str(out), exceptions=tmp_path / "none.yml")
    assert result.exit_code == 1, result.output
    assert "Scope:" not in result.stdout
    assert json.loads(out.read_text())["selection"] is None


def _manifest_nodes(target_dir: Path) -> dict[str, Any]:
    nodes: dict[str, Any] = json.loads((target_dir / "manifest.json").read_text())["nodes"]
    return {uid: n for uid, n in nodes.items() if n["resource_type"] == "model"}


@requires_dbt
@pytest.mark.parametrize("selector", ["tag:finance", "path:models/marts"])
def test_tag_and_path_selectors_match_dbt(target_dir: Path, selector: str) -> None:
    nodes = _manifest_nodes(target_dir)
    if selector.startswith("tag:"):
        expected = {uid for uid, n in nodes.items() if "finance" in n["tags"]}
        assert expected == {FCT_ORDERS, PKG + "fct_order_payments"}
    else:
        expected = {
            uid for uid, n in nodes.items() if n["original_file_path"].startswith("models/marts/")
        }
    ids = select_models(target_dir.parent, None, None, select=[selector])
    assert ids == expected
    # And the scan runs the rules on exactly those models.
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(target_dir / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--select",
            selector,
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert f"Scope: {len(expected)} of {len(nodes)} models (--select {selector})" in result.stdout


@requires_dbt
def test_select_with_parents_scans_parents(target_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.csv"
    result = _invoke(
        "scan",
        target_dir,
        "--select",
        "+fct_orders",
        "--out",
        str(out),
        exceptions=tmp_path / "none.yml",
    )
    assert result.exit_code == 1, result.output
    models = {r["model"] for r in _rows(out.read_text())}
    assert "fct_orders" in models
    assert models - {"fct_orders"} <= {"stg_orders", "stg_customers", "int_orders_enriched"}
    assert models - {"fct_orders"}, "parents of fct_orders have planted findings too"
    full = [r for r in _rows(GOLDEN.read_text()) if r["model"] in models]
    assert _without_id(_rows(out.read_text())) == _without_id(full)


@requires_dbt
def test_exception_outside_selection_is_not_orphaned(target_dir: Path, tmp_path: Path) -> None:
    exceptions = tmp_path / "exceptions.yml"
    exceptions.write_text(
        yaml.safe_dump(
            {
                "exceptions": [
                    # Matches no finding: orphaned in a full scan.
                    {"case": 13, "model": "dim_customers", "reason": "stale entry"},
                ]
            }
        )
    )
    full = _invoke("scan", target_dir, "--fail-on", "exception_orphaned", exceptions=exceptions)
    assert full.exit_code == 1, full.output
    assert "1 exception_orphaned" in full.stdout

    scoped = _invoke(
        "scan",
        target_dir,
        "--select",
        "fct_orders",
        "--fail-on",
        "exception_orphaned",
        exceptions=exceptions,
    )
    assert scoped.exit_code == 0, scoped.output
    assert "0 exception_orphaned" in scoped.stdout

    # A stale entry for a selected model is still orphaned.
    exceptions.write_text(
        yaml.safe_dump({"exceptions": [{"case": 13, "model": "fct_orders", "reason": "stale"}]})
    )
    scoped = _invoke(
        "scan",
        target_dir,
        "--select",
        "fct_orders",
        "--fail-on",
        "exception_orphaned",
        exceptions=exceptions,
    )
    assert scoped.exit_code == 1, scoped.output
    assert "1 exception_orphaned" in scoped.stdout


@requires_dbt
def test_empty_selection_exits_0(target_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    # Matches only seeds and sources: no model.
    result = _invoke(
        "scan",
        target_dir,
        "--select",
        "source:shop resource_type:seed",
        "--out",
        str(out),
        exceptions=tmp_path / "none.yml",
    )
    assert result.exit_code == 0, result.output
    assert "Nothing to scan" in result.stdout
    assert "Result: PASS" in result.stdout
    report = json.loads(out.read_text())
    assert report["findings"] == [] and report["selection"]["selected_models"] == 0


@requires_dbt
def test_state_modified(target_dir: Path, tmp_path: Path) -> None:
    missing_state = _invoke(
        "scan", target_dir, "--select", "state:modified", exceptions=tmp_path / "none.yml"
    )
    assert missing_state.exit_code == 2
    assert "needs --state" in missing_state.output

    # The comparison manifest is the current one: nothing is modified.
    state = tmp_path / "prod"
    state.mkdir()
    shutil.copy(target_dir / "manifest.json", state / "manifest.json")
    result = _invoke(
        "scan",
        target_dir,
        "--select",
        "state:modified",
        "--state",
        str(state),
        exceptions=tmp_path / "none.yml",
    )
    assert result.exit_code == 0, result.output
    assert "Nothing to scan" in result.stdout


@requires_dbt
def test_dbt_ls_error_exits_2(target_dir: Path, tmp_path: Path) -> None:
    result = _invoke(
        "scan", target_dir, "--select", "nosuchmethod:x", exceptions=tmp_path / "none.yml"
    )
    assert result.exit_code == 2
    assert "dbt ls failed" in result.output
    assert "nosuchmethod" in result.output


@requires_dbt
def test_python_model_selected(target_dir: Path, tmp_path: Path) -> None:
    result = _invoke(
        "scan", target_dir, "--select", "py_order_counts", exceptions=tmp_path / "none.yml"
    )
    assert result.exit_code == 0, result.output
    assert "py_order_counts: python model" in result.stdout
    assert "  1 of them selected" in result.stdout
    assert "Findings: 0 in 1 selected models" in result.stdout


@requires_dbt
def test_baseline_select_adds_only_selected_models(target_dir: Path, tmp_path: Path) -> None:
    exceptions = tmp_path / "exceptions.yml"
    result = _invoke("baseline", target_dir, "--select", "fct_orders", exceptions=exceptions)
    assert result.exit_code == 0, result.output
    entries = yaml.safe_load(exceptions.read_text())["exceptions"]
    assert entries and {e["model"] for e in entries} == {"fct_orders"}

    full = _invoke("scan", target_dir, exceptions=exceptions)
    assert full.exit_code == 1, full.output  # the other models' findings still fail
    assert f"{len(entries)} exception," in full.stdout
    assert "0 exception_orphaned" in full.stdout

    # An empty selection leaves the file alone.
    before = exceptions.read_text()
    again = _invoke("baseline", target_dir, "--select", "resource_type:seed", exceptions=exceptions)
    assert again.exit_code == 0, again.output
    assert "Nothing to scan" in again.stdout
    assert exceptions.read_text() == before


@requires_dbt
def test_suggest_select(target_dir: Path, tmp_path: Path) -> None:
    result = _invoke("suggest", target_dir, "--select", "fct_orders", exceptions=tmp_path / "n")
    assert result.exit_code == 0, result.output
    assert "Scope: 1 of 18 models" in result.stderr
    assert "Scope:" not in result.stdout


@requires_dbt
def test_manifest_older_than_project(target_dir: Path, tmp_path: Path) -> None:
    """A selected model missing from the manifest is listed with a hint to re-compile."""
    manifest = json.loads((target_dir / "manifest.json").read_text())
    del manifest["nodes"][PKG + "fct_shipment_labels"]
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--manifest",
            str(tmp_path / "manifest.json"),
            "--catalog",
            str(target_dir / "catalog.json"),
            "--project-dir",
            str(target_dir.parent),
            "--exceptions",
            str(tmp_path / "none.yml"),
            "--select",
            "fct_orders fct_shipment_labels",
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Scope: 1 of 17 models" in result.stdout
    assert "1 selected models are not in the manifest" in result.stdout
    assert "re-run `dbt compile`" in result.stdout
    assert f"    {PKG}fct_shipment_labels" in result.stdout


# ---------------------------------------------------------------------------- --changed-only


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="git not on PATH")
def test_changed_sql_files_lists_staged_sql_relative_to_project(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    project = repo / "dbt"
    (project / "models").mkdir(parents=True)
    for name in ("a", "b", "gone"):
        (project / "models" / f"{name}.sql").write_text("select 1")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    assert changed_sql_files(project) == []

    (project / "models" / "a.sql").write_text("select 2")  # modified, staged
    (project / "models" / "b.sql").write_text("select 2")  # modified, not staged
    (project / "models" / "new.sql").write_text("select 3")  # added
    (project / "models" / "gone.sql").unlink()  # deleted
    (project / "models" / "a.yml").write_text("version: 2")  # not .sql
    # The repo's paths are under dbt/; git runs in the project, so they come relative to it.
    _git(project, "add", "models/a.sql", "models/new.sql", "models/gone.sql", "models/a.yml")

    assert changed_sql_files(project) == ["models/a.sql", "models/new.sql"]


def test_changed_sql_files_outside_git(tmp_path: Path) -> None:
    with pytest.raises(SelectionError, match="git diff failed"):
        changed_sql_files(tmp_path)


@requires_dbt
def test_changed_only_selects_staged_models(
    target_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tripwire.cli as cli

    monkeypatch.setattr(cli, "changed_sql_files", lambda project: ["models/marts/fct_orders.sql"])
    out = tmp_path / "r.csv"
    result = _invoke(
        "scan", target_dir, "--changed-only", "--out", str(out), exceptions=tmp_path / "n.yml"
    )
    assert result.exit_code == 1, result.output
    assert "Changed: 1 staged .sql files" in result.stdout
    assert "Scope: 1 of 18 models (--changed-only)" in result.stdout
    assert {r["model"] for r in _rows(out.read_text())} == {"fct_orders"}

    monkeypatch.setattr(cli, "changed_sql_files", lambda project: [])
    result = _invoke("scan", target_dir, "--changed-only", exceptions=tmp_path / "n.yml")
    assert result.exit_code == 0, result.output
    assert "Nothing to scan" in result.stdout


def test_changed_only_with_select_exits_2(target_dir: Path, tmp_path: Path) -> None:
    result = _invoke(
        "scan", target_dir, "--changed-only", "--select", "a", exceptions=tmp_path / "n.yml"
    )
    assert result.exit_code == 2
    assert "--changed-only" in result.output
