"""Phase 5: exceptions, fingerprints and baseline."""

from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.test_rules import MODEL, detect
from tripwire.artifacts import Node
from tripwire.exceptions import (
    ExceptionEntry,
    ExceptionsError,
    ExceptionSet,
    LoadedException,
    Matcher,
    apply_exceptions,
    baseline_entries,
    load_exceptions,
    write_baseline,
)
from tripwire.rules import Finding

TODAY = date(2026, 12, 6)


def _one(sql: str, case: int, dialect: str = "duckdb") -> Finding:
    (finding,) = detect(sql, case, dialect=dialect)
    return finding


def _apply(
    findings: list[Finding], *entries: dict[str, Any], dialect: str = "duckdb"
) -> tuple[list[Finding], list[LoadedException]]:
    loaded = [
        LoadedException(ExceptionEntry.model_validate(e), f"x.yml:{i}")
        for i, e in enumerate(entries)
    ]
    matcher = Matcher(ExceptionSet(loaded), dialect, names={MODEL: "m"}, today=TODAY)
    applied = apply_exceptions(findings, matcher)
    return applied.findings, applied.orphaned


ADD = 'select o.amount + o.fee as total from "db"."main"."orders" as o'


# ----------------------------------------------------------------------------- fingerprint


@pytest.mark.parametrize(
    "variant",
    [
        'SELECT   O.AMOUNT\n   +   O.FEE   AS TOTAL\nFROM "db"."main"."orders" AS O',
        'select o.amount + o.fee as total -- comment\nfrom "db"."main"."orders" as o',
        'select\n  o.amount + o.fee as total,\n  o.order_id\nfrom "db"."main"."orders" as o',
    ],
)
def test_reformatting_keeps_the_fingerprint(variant: str) -> None:
    assert _one(variant, 21).fingerprint == _one(ADD, 21).fingerprint


@pytest.mark.parametrize(
    "variant",
    [
        'select o.amount + o.order_id as total from "db"."main"."orders" as o',
        'select o.amount * 2 + o.fee as total from "db"."main"."orders" as o',
    ],
)
def test_changing_the_expression_changes_the_fingerprint(variant: str) -> None:
    assert _one(variant, 21).fingerprint != _one(ADD, 21).fingerprint


def test_fingerprint_is_short_hex() -> None:
    fingerprint = _one(ADD, 21).fingerprint
    assert len(fingerprint) == 8
    int(fingerprint, 16)


def test_fingerprint_depends_on_case() -> None:
    sql = 'select o.amount - o.fee as total from "db"."main"."orders" as o'
    assert _one(sql, 22).fingerprint != _one(ADD, 21).fingerprint


# ------------------------------------------------------------------------------ validation


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "tripwire_exceptions.yml"
    path.write_text(text)
    return path


def test_entry_without_reason_fails_with_file_and_line(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "exceptions:\n"
        "  - case: 21\n    model: m\n    reason: ok\n"
        "  - case: 22\n    model: m\n    owner: aga\n",
    )
    with pytest.raises(ExceptionsError) as error:
        load_exceptions(path)
    message = str(error.value)
    assert f"{path}:5: exceptions[1]" in message
    assert "`reason` is required (why the finding is accepted)" in message


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("exceptions:\n  - case: 21\n    model: m\n    reason: '  '\n", "must not be blank"),
        ("exceptions:\n  - case: 21\n    reason: x\n", "`model` is required"),
        ("exceptions:\n  - case: 21\n    model: m\n    reason: x\n    why: y\n", "unknown key"),
        ("exceptions:\n  - case: x\n    model: m\n    reason: x\n", "`case`"),
        (
            "exceptions:\n  - case: 21\n    model: m\n    reason: x\n    expires: soon\n",
            "`expires`",
        ),
        ("exceptions: {}\n", "must be a list"),
        ("rules: []\n", "unknown top-level keys"),
        ("exceptions: [\n", "not valid YAML"),
    ],
)
def test_invalid_entries(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ExceptionsError, match=message):
        load_exceptions(_write(tmp_path, text))


def test_missing_or_empty_file_has_no_entries(tmp_path: Path) -> None:
    assert load_exceptions(tmp_path / "nope.yml").entries == []
    assert load_exceptions(_write(tmp_path, "")).entries == []
    assert load_exceptions(_write(tmp_path, "exceptions:\n")).entries == []


def test_numeric_fingerprint_is_read_as_text(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "exceptions:\n  - case: 21\n    model: m\n    fingerprint: 12345678\n    reason: x\n",
    )
    assert load_exceptions(path).entries[0].entry.fingerprint == "12345678"


def _node(meta: dict[str, Any]) -> Node:
    return Node(
        MODEL,
        "m",
        "model",
        '"db"."main"."m"',
        "select 1",
        "sql",
        (),
        patch_path="p://models/_models.yml",
        meta=meta,
    )


def test_meta_entries_are_loaded_and_merged(tmp_path: Path) -> None:
    path = _write(tmp_path, "exceptions:\n  - case: 21\n    model: m\n    reason: file\n")
    node = _node({"tripwire": {"exceptions": [{"case": 22, "reason": "meta"}]}})
    loaded = load_exceptions(path, {MODEL: node}).entries
    assert [(e.entry.case, e.entry.model, e.entry.reason) for e in loaded] == [
        (21, "m", "file"),
        (22, MODEL, "meta"),
    ]
    assert loaded[1].source == f"models/_models.yml (meta of {MODEL})"


def test_invalid_meta_entry_names_the_yml(tmp_path: Path) -> None:
    node = _node({"tripwire": {"exceptions": [{"case": 22}]}})
    with pytest.raises(ExceptionsError, match=r"models/_models.yml \(meta of model.p.m\)"):
        load_exceptions(None, {MODEL: node})


def test_duplicates_are_detected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "exceptions:\n  - case: 21\n    model: m\n    reason: a\n"
        "  - case: 21\n    model: M\n    reason: b\n"
        "  - case: 21\n    model: m\n    column: fee\n    reason: c\n",
    )
    node = _node({"tripwire": {"exceptions": [{"case": 21, "reason": "meta"}]}})
    loaded = load_exceptions(path, {MODEL: node})
    assert [(later.entry.reason, earlier.entry.reason) for later, earlier in loaded.duplicates] == [
        ("b", "a"),
        ("meta", "a"),
    ]


# -------------------------------------------------------------------------------- matching


def test_unmatched_finding_is_open() -> None:
    (finding,), orphaned = _apply([_one(ADD, 21)])
    assert finding.status == "open"
    assert orphaned == []


def test_matching_by_model_case_column_and_fingerprint() -> None:
    finding = _one(ADD, 21)
    for entry in (
        {"case": 21, "model": "m", "reason": "r"},
        {"case": 21, "model": MODEL, "reason": "r"},
        {"case": 21, "model": "m", "column": "FEE", "reason": "r"},
        {"case": 21, "model": "m", "fingerprint": finding.fingerprint, "reason": "r"},
    ):
        (applied,), orphaned = _apply([finding], entry)
        assert (applied.status, applied.exception_reason) == ("exception", "r"), entry
        assert orphaned == []


@pytest.mark.parametrize(
    "entry",
    [
        {"case": 22, "model": "m", "reason": "r"},
        {"case": 21, "model": "other", "reason": "r"},
        {"case": 21, "model": "m", "column": "status", "reason": "r"},
        {"case": 21, "model": "m", "fingerprint": "00000000", "reason": "r"},
    ],
)
def test_non_matching_entry_is_orphaned(entry: dict[str, Any]) -> None:
    (applied,), orphaned = _apply([_one(ADD, 21)], entry)
    assert applied.status == "open"
    assert [o.entry.reason for o in orphaned] == ["r"]


def test_column_match_is_normalized_for_snowflake() -> None:
    finding = _one(ADD.replace('"db"."main"."orders"', "db.main.orders"), 21, "snowflake")
    (applied,), _ = _apply(
        [finding], {"case": 21, "model": "m", "column": "fee", "reason": "r"}, dialect="snowflake"
    )
    assert applied.status == "exception"


def test_most_specific_entry_decides() -> None:
    finding = _one(ADD, 21)
    model = {"case": 21, "model": "m", "reason": "model"}
    column = {"case": 21, "model": "m", "column": "fee", "reason": "column"}
    print_ = {"case": 21, "model": "m", "fingerprint": finding.fingerprint, "reason": "print"}
    (applied,), orphaned = _apply([finding], model, column, print_)
    assert applied.exception_reason == "print"
    assert orphaned == []  # all three match, so none is orphaned
    (applied,), _ = _apply([finding], model, column)
    assert applied.exception_reason == "column"


def test_expired_exception_turns_the_finding_back_to_failing() -> None:
    finding = _one(ADD, 21)
    entry = {"case": 21, "model": "m", "reason": "r", "expires": date(2026, 12, 5)}
    (applied,), orphaned = _apply([finding], entry)
    assert applied.status == "exception_expired"
    assert orphaned == []
    # Valid through the expiry day itself.
    (applied,), _ = _apply([finding], {**entry, "expires": TODAY})
    assert applied.status == "exception"


def test_valid_entry_wins_over_expired_one_at_the_same_level() -> None:
    finding = _one(ADD, 21)
    expired = {"case": 21, "model": "m", "reason": "old", "expires": date(2020, 1, 1)}
    valid = {"case": 21, "model": "m", "reason": "new"}
    (applied,), _ = _apply([finding], expired, valid)
    assert (applied.status, applied.exception_reason) == ("exception", "new")


def test_expired_specific_entry_is_not_rescued_by_a_broad_one() -> None:
    finding = _one(ADD, 21)
    expired = {
        "case": 21,
        "model": "m",
        "fingerprint": finding.fingerprint,
        "reason": "old",
        "expires": date(2020, 1, 1),
    }
    (applied,), _ = _apply([finding], expired, {"case": 21, "model": "m", "reason": "broad"})
    assert applied.status == "exception_expired"


# -------------------------------------------------------------------------------- baseline


def test_baseline_entries_cover_open_findings_only() -> None:
    findings = detect(
        'select o.amount + o.fee as a, o.amount - o.fee as b from "db"."main"."orders" as o'
    )
    applied, _ = _apply(findings, {"case": 22, "model": "m", "reason": "accepted"})
    entries = baseline_entries(applied, {MODEL: "m"}, TODAY)
    (add,) = [f for f in applied if f.case == 21]
    assert entries == [
        {"case": 21, "model": "m", "fingerprint": add.fingerprint, "reason": "baseline 2026-12"}
    ]


def test_baseline_entry_names_a_single_column() -> None:
    finding = _one('select o.amount + 1 as a from "db"."main"."orders" as o', 21)
    (entry,) = baseline_entries([finding], {MODEL: "m"}, TODAY)
    assert entry["column"] == "amount"


def _entry(fingerprint: str) -> dict[str, Any]:
    return {"case": 21, "model": "m", "fingerprint": fingerprint, "reason": "baseline 2026-12"}


def test_write_baseline_creates_the_file(tmp_path: Path) -> None:
    path = tmp_path / "tripwire_exceptions.yml"
    write_baseline(path, [_entry("12345678"), _entry("abc")])
    assert yaml.safe_load(path.read_text()) == {"exceptions": [_entry("12345678"), _entry("abc")]}
    assert load_exceptions(path).entries[0].entry.fingerprint == "12345678"


def test_write_baseline_appends_and_keeps_comments(tmp_path: Path) -> None:
    path = _write(
        tmp_path, "# keep me\nexceptions:\n  - case: 22  # and me\n    model: m\n    reason: x\n"
    )
    write_baseline(path, [_entry("abc")])
    text = path.read_text()
    assert "# keep me" in text and "# and me" in text
    assert [e.entry.reason for e in load_exceptions(path).entries] == ["x", "baseline 2026-12"]


def test_write_baseline_rewrites_flow_style(tmp_path: Path) -> None:
    path = _write(tmp_path, "exceptions: [{case: 22, model: m, reason: x}]\n")
    write_baseline(path, [_entry("abc")])
    assert [e.entry.reason for e in load_exceptions(path).entries] == ["x", "baseline 2026-12"]
