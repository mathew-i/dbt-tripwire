"""Phase 7: `tripwire suggest` and its effect on the scan's exit code."""

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tripwire.artifacts import Node
from tripwire.cli import app
from tripwire.coverage import ColumnCoverage, PathCoverage
from tripwire.lineage import Origin
from tripwire.rules import Finding, FindingColumn
from tripwire.suggest import Suggester, render_suggestions, yml_file

DBT = Path(sys.executable).parent / "dbt"


def _invoke(command: str, target: Path, catalog: Path, project: Path, exceptions: Path) -> Any:
    return CliRunner().invoke(
        app,
        [
            command,
            "--manifest",
            str(target / "manifest.json"),
            "--catalog",
            str(catalog),
            "--project-dir",
            str(project),
            "--exceptions",
            str(exceptions),
        ],
    )


def _sections(text: str) -> dict[str, str]:
    """`suggest` output split into `{file: yml}`; each block starts with `# <file>`."""
    out: dict[str, str] = {}
    for block in text.split("\n\n"):
        lines = block.strip("\n").splitlines()
        if not lines or not lines[0].startswith("# "):
            continue
        name = lines[0][2:].split("  (")[0].strip()
        if name.endswith(".yml"):
            out[name] = "\n".join(lines[1:]) + "\n"
    return out


def _add_tests(target: dict[str, Any], new: dict[str, Any]) -> None:
    key = "tests" if "tests" in target and "data_tests" not in target else "data_tests"
    for k in ("data_tests", "tests"):
        if k in new:
            target.setdefault(key, []).extend(new[k])
    for column in new.get("columns", []):
        existing = next(
            (c for c in target.setdefault("columns", []) if c["name"] == column["name"]), None
        )
        if existing is None:
            target["columns"].append(column)
        else:
            _add_tests(existing, column)


def _merge(doc: dict[str, Any], snippet: dict[str, Any]) -> None:
    """Merge a suggested yml block into a dbt yml document, as a person would."""
    for kind in ("models", "seeds", "snapshots"):
        for entry in snippet.get(kind, []):
            nodes = doc.setdefault(kind, [])
            existing = next((n for n in nodes if n["name"] == entry["name"]), None)
            if existing is None:
                nodes.append(entry)
            else:
                _add_tests(existing, entry)
    for source in snippet.get("sources", []):
        sources = doc.setdefault("sources", [])
        mine = next(s for s in sources if s["name"] == source["name"])
        for table in source["tables"]:
            existing = next(
                (t for t in mine.setdefault("tables", []) if t["name"] == table["name"]), None
            )
            if existing is None:
                mine["tables"].append(table)
            else:
                _add_tests(existing, table)


@pytest.fixture(scope="module")
def suggested(target_dir: Path, fixture_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> str:
    tmp = tmp_path_factory.mktemp("suggest")
    result = _invoke(
        "suggest", target_dir, target_dir / "catalog.json", fixture_dir, tmp / "exceptions.yml"
    )
    assert result.exit_code == 0, result.output
    assert "Suggest: 13 tests, 1 findings no test can cover" in result.stderr
    return str(result.stdout)


def test_suggest_stdout_is_only_snippets(suggested: str) -> None:
    assert "Dialect:" not in suggested  # the scan summary goes to stderr
    sections = _sections(suggested)
    assert set(sections) == {
        "models/intermediate/_intermediate.yml",
        "models/intermediate/int_orders_enriched.yml",
        "models/staging/_sources.yml",
        "exceptions.yml",
    }
    for text in sections.values():
        assert isinstance(yaml.safe_load(text), dict)


def test_suggest_tests_at_the_origin(suggested: str) -> None:
    sections = {k: yaml.safe_load(v) for k, v in _sections(suggested).items()}
    (shop,) = sections["models/staging/_sources.yml"]["sources"]
    tests = {
        (t["name"], c["name"], str(test))
        for t in shop["tables"]
        for c in t["columns"]
        for test in c["data_tests"]
    }
    assert ("orders", "customer_id", "not_null") in tests  # U01, U08, U15 at the source
    assert ("shipments", "shipment_id", "unique") in tests  # U20, case 2
    assert ("payments", "payment_method", "not_null") in tests  # U07's filtered column
    assert ("orders", "amount", "not_null") in tests  # U10: under its source name
    # A computed origin gets the test in the model that computes it; that model has no yml.
    (model,) = sections["models/intermediate/int_orders_enriched.yml"]["models"]
    assert {c["name"] for c in model["columns"]} == {"gross_amount", "discount"}
    # Paths that are covered or weakly covered get nothing: stg_payments.order_id is guarded.
    assert "stg_payments" not in suggested
    # The outer join read in fct_order_payments (U12) cannot be covered by a test.
    (entry,) = sections["exceptions.yml"]["exceptions"]
    assert (entry["case"], entry["model"], entry["reason"]) == (22, "fct_order_payments", "")
    assert "nullable side of an outer join" in suggested


@pytest.mark.skipif(not DBT.exists(), reason="dbt is not installed")
def test_exit_code_0_after_applying_suggestions(
    suggested: str, target_dir: Path, fixture_dir: Path, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    shutil.copytree(fixture_dir, project, ignore=shutil.ignore_patterns("target", "logs", "*.wal"))
    exceptions = project / "tripwire_exceptions.yml"
    catalog = target_dir / "catalog.json"  # the suggested tests add no columns

    # The unmodified fixture fails.
    result = _invoke("scan", target_dir, catalog, project, exceptions)
    assert result.exit_code == 1, result.output

    for name, text in _sections(suggested).items():
        if name == "exceptions.yml":
            continue
        path = project / name
        doc = yaml.safe_load(path.read_text()) if path.exists() else {"version": 2}
        _merge(doc, yaml.safe_load(text))
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
    subprocess.run(
        [str(DBT), "compile", "--profiles-dir", ".", "--project-dir", "."],
        cwd=project,
        check=True,
        capture_output=True,
    )

    # Every test-coverable finding is covered now; only the outer join read (U12) fails.
    result = _invoke("scan", project / "target", catalog, project, exceptions)
    assert result.exit_code == 1, result.output
    assert "Status: 1 failing (1 missing," in result.stdout
    assert "Tests: 33 generic tests" in result.stdout

    # The suggested exception entry, as printed: the empty reason stops the scan.
    exceptions.write_text(_sections(suggested)["exceptions.yml"])
    result = _invoke("scan", project / "target", catalog, project, exceptions)
    assert result.exit_code == 2
    assert "reason" in result.output

    # With a reason written in, nothing fails.
    text = exceptions.read_text().replace("reason: ''", "reason: 'no payment means no net'")
    exceptions.write_text(text)
    result = _invoke("scan", project / "target", catalog, project, exceptions)
    assert result.exit_code == 0, result.output
    assert "Result: PASS" in result.stdout
    # And suggest has nothing more to say.
    result = _invoke("suggest", project / "target", catalog, project, exceptions)
    assert result.stdout.startswith("# No tests to suggest.")


# ----------------------------------------------------------------------------------- units

M = "model.p.fct"
UP = "model.p.int_keys"


def _node(unique_id: str, resource_type: str = "model", **kw: Any) -> Node:
    return Node(
        unique_id=unique_id,
        name=unique_id.rsplit(".", 1)[-1],
        resource_type=resource_type,
        relation_name=None,
        compiled_code=None,
        language="sql",
        depends_on=(),
        **kw,
    )


NODES = {
    M: _node(M, original_file_path="models/fct.sql"),
    UP: _node(
        UP, original_file_path="models/int/int_keys.sql", patch_path="p://models/int/_int.yml"
    ),
    "source.p.raw.events": _node(
        "source.p.raw.events",
        "source",
        source_name="raw",
        original_file_path="models/_sources.yml",
    ),
}


def _column(name: str, role: str, origin: Origin, group: str = "") -> FindingColumn:
    path = PathCoverage(origin, "missing", None, (), origin.path)
    return FindingColumn(
        name, UP, role, (origin,), group, coverage=ColumnCoverage("missing", (path,))
    )


def test_multi_column_key_gets_one_combination_test() -> None:
    a = Origin(UP, "k1", "grain_change", (M, UP), columns=("k1", "k1"))
    b = Origin(UP, "k2", "grain_change", (M, UP), columns=("key_2", "k2"))
    finding = Finding(
        2,
        M,
        "x.k1 = y.k1 AND x.key_2 = y.k2",
        (_column("k1", "one_side_key", a, "right"), _column("key_2", "one_side_key", b, "right")),
        status="missing",
    )
    suggestions = Suggester(NODES).build([finding])
    (test,) = suggestions.tests
    assert (test.node, test.columns, test.test) == (
        UP,
        ("k1", "k2"),
        "dbt_utils.unique_combination_of_columns",
    )
    text = render_suggestions(suggestions, NODES, dbt_version="1.10.2")
    assert "# models/int/_int.yml\nmodels:\n  - name: int_keys\n    data_tests:\n" in text
    assert (
        "      - dbt_utils.unique_combination_of_columns:\n"
        "          arguments:\n"
        "            combination_of_columns: [k1, k2]\n"
    ) in text
    # dbt before 1.10 has no `arguments:`, before 1.8 the key is `tests:`.
    old = render_suggestions(suggestions, NODES, dbt_version="1.7.4")
    assert "    tests:\n      # fixes F001 case 2 fct " in old
    assert "      - dbt_utils.unique_combination_of_columns:\n" in old
    assert "        combination_of_columns: [k1, k2]\n" in old


def test_relationships_to_the_right_key_relation() -> None:
    left = Origin(
        "source.p.raw.events",
        "order_id",
        "source",
        (M, "source.p.raw.events"),
        columns=("order_id", "order_id"),
    )
    right = Origin(UP, "id", "computed", (M, UP), columns=("order_id", "id"))
    finding = Finding(
        5,
        M,
        "WHERE p.method = 'card'",
        (_column("order_id", "join_key_left", left),),
        related=(FindingColumn("order_id", UP, "join_key_right", (right,)),),
        status="partially_covered",
    )
    suggestions = Suggester(NODES).build([finding])
    (test,) = suggestions.tests
    assert (test.test, test.to, test.to_field) == ("relationships", UP, "id")
    text = render_suggestions(suggestions, NODES, dbt_version="1.10.0", dialect="snowflake")
    assert (
        "sources:\n  - name: raw\n    tables:\n      - name: events\n        columns:\n"
        "          - name: order_id\n            data_tests:\n"
    ) in text
    assert "to: ref('int_keys')\n" in text and "field: id\n" in text


def test_statuses_that_get_suggestions() -> None:
    origin = Origin(UP, "a", "computed", (M, UP), columns=("a", "a"))
    findings = [
        Finding(21, M, s, (_column("a", "operand", origin),), expression=s, status=s)
        for s in ("missing", "exception", "weakly_covered", "exception_expired", "covered")
    ]
    tests = Suggester(NODES).build(findings).tests
    (test,) = tests
    assert {f.status for f in test.findings} == {"missing", "exception_expired"}


def test_yml_file() -> None:
    assert yml_file(NODES[M]) == ("models/fct.yml", False)
    assert yml_file(NODES[UP]) == ("models/int/_int.yml", True)
    assert yml_file(NODES["source.p.raw.events"]) == ("models/_sources.yml", True)
