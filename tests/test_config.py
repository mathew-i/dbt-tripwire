"""tripwire.yml loading."""

from pathlib import Path

import pytest

from tripwire.config import ConfigError, TripwireConfig, load_config, parse_statuses


def test_defaults_without_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    config = load_config(None)
    assert config == TripwireConfig()
    assert config.almost_unique_max_dup_ratio == 0.01
    assert config.uniqueness_tests["unique"] == "column_name"


def test_reads_tripwire_yml_from_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "tripwire.yml").write_text("almost_unique_max_dup_ratio: 0.01\n")
    monkeypatch.chdir(tmp_path)
    assert load_config(None).almost_unique_max_dup_ratio == 0.01


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("almost_unique_max_dup_ratio: 1.5\n", "almost_unique_max_dup_ratio"),
        ("almost_unique_max_dup_ration: 0.1\n", "almost_unique_max_dup_ration"),
        ("- a\n- b\n", "mapping"),
        ("a: [\n", "not valid YAML"),
    ],
)
def test_invalid_config(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "tripwire.yml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_missing_explicit_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yml")


def test_null_preserving_functions(tmp_path: Path) -> None:
    assert "upper" in TripwireConfig().null_preserving_functions
    assert "coalesce" not in TripwireConfig().null_preserving_functions
    path = tmp_path / "tripwire.yml"
    path.write_text("null_preserving_functions: [upper, my_udf]\n")
    assert load_config(path).null_preserving_functions == ["upper", "my_udf"]


def test_phase_7_settings(tmp_path: Path) -> None:
    path = tmp_path / "tripwire.yml"
    path.write_text(
        "dialect: snowflake\nenabled_cases: [1, 44]\nfail_on: [missing, Exception_Expired]\n"
    )
    config = load_config(path)
    assert config.dialect == "snowflake"
    assert config.enabled_cases == [1, 44]
    assert config.fail_on == ["missing", "exception_expired"]
    defaults = TripwireConfig()
    assert defaults.fail_on == ["missing", "partially_covered", "exception_expired"]
    assert defaults.enabled_cases == [1, 2, 5, 13, 17, 21, 22, 44, 58]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("enabled_cases: [1, 3]\n", "unknown cases [3]"),
        ("fail_on: [missing, failing]\n", "unknown status failing"),
    ],
)
def test_phase_7_settings_are_validated(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "tripwire.yml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        load_config(path)


def test_parse_statuses() -> None:
    assert parse_statuses("missing, partially_covered") == ["missing", "partially_covered"]
    assert parse_statuses("none") == parse_statuses("") == []
    with pytest.raises(ValueError, match="unknown status"):
        parse_statuses("missin")
