"""`tripwire.yml`: settings the team tunes without a code change.

Phase 3 reads what join cardinality needs, Phase 4 the NULL-preserving allowlist of the
upstream walk, Phase 6 the tests that count as coverage, Phase 7 the dialect, the enabled cases
and the statuses that fail a scan.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

DEFAULT_CONFIG_FILE = "tripwire.yml"

# Generic tests that prove uniqueness, mapped to the kwarg that lists the columns.
# `column_name` means the column the test is attached to.
DEFAULT_UNIQUENESS_TESTS: dict[str, str] = {
    "unique": "column_name",
    "dbt_utils.unique_combination_of_columns": "combination_of_columns",
    "dbt_expectations.expect_column_values_to_be_unique": "column_name",
    "dbt_expectations.expect_compound_columns_to_be_unique": "column_list",
}

# Generic tests that prove a column has no NULLs (cases 1, 13, 17, 21, 22, 44, 58 and the
# filtered column of case 5), mapped to the kwarg that names the column.
DEFAULT_NOT_NULL_TESTS: dict[str, str] = {
    "not_null": "column_name",
    "dbt_expectations.expect_column_values_to_not_be_null": "column_name",
}

# Generic tests that prove every value of a column exists in another relation (case 5), mapped
# to the kwarg that names the column in that relation. The relation is the test's other
# dependency in the manifest (`to: ref(...)` / `source(...)`).
DEFAULT_RELATIONSHIP_TESTS: dict[str, str] = {
    "relationships": "field",
}

# Functions that return NULL exactly when their (first) argument is NULL. A column under one of
# these is still "the same column" for NULL purposes, so the upstream walk continues through it.
# Names are matched case-insensitively against every SQL name of the function (`substr` and
# `substring` parse to one function; `ltrim` / `rtrim` parse to `trim`). `cast` is plain CAST
# only: TRY_CAST turns bad values into NULL.
DEFAULT_NULL_PRESERVING_FUNCTIONS: tuple[str, ...] = (
    "upper",
    "lower",
    "trim",
    "ltrim",
    "rtrim",
    "cast",
    "round",
    "abs",
    "substr",
)


# Cases tripwire has rules for, in the numbering of the silent killers list.
ALL_CASES: tuple[int, ...] = (1, 2, 5, 13, 17, 21, 22, 44, 58)

# Every status a finding (or an exception entry) can have in a scan.
STATUSES: tuple[str, ...] = (
    "covered",
    "weakly_covered",
    "partially_covered",
    "missing",
    "exception",
    "exception_expired",
    "exception_orphaned",
)

# Statuses that fail a scan (exit code 1) unless `fail_on` / `--fail-on` says otherwise.
DEFAULT_FAIL_ON: tuple[str, ...] = ("missing", "partially_covered", "exception_expired")


class ConfigError(Exception):
    """tripwire.yml cannot be read or is invalid."""


class TripwireConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dialect: str | None = None
    """SQL dialect (`duckdb`, `snowflake`). `--dialect` wins; without either, the manifest's
    adapter type."""

    enabled_cases: list[int] = Field(default_factory=lambda: list(ALL_CASES))
    """Cases to detect; the others are not run."""

    fail_on: list[str] = Field(default_factory=lambda: list(DEFAULT_FAIL_ON))
    """Statuses that make `tripwire scan` exit 1. `--fail-on` wins."""

    almost_unique_max_dup_ratio: float = Field(default=0.01, ge=0, le=1)
    """Data profile (case 2): a join side is "one" when duplicated keys / all distinct keys
    (NULL keys excluded) is at most this."""

    uniqueness_tests: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_UNIQUENESS_TESTS))
    """Test name (`namespace.name` for package tests) -> kwarg holding the key columns. Used by
    the case 2 fallback (Phase 3) and as case 2 coverage (Phase 6)."""

    not_null_tests: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_NOT_NULL_TESTS))
    """Coverage (Phase 6): test name -> kwarg naming the column (`column_name` for the column
    the test is attached to). Sufficient for every case but 2."""

    relationship_tests: dict[str, str] = Field(
        default_factory=lambda: dict(DEFAULT_RELATIONSHIP_TESTS)
    )
    """Coverage (Phase 6), case 5: test name -> kwarg naming the column in the related
    relation."""

    null_preserving_functions: list[str] = Field(
        default_factory=lambda: list(DEFAULT_NULL_PRESERVING_FUNCTIONS)
    )
    """Upstream walk (Phase 4): functions it continues through. Any other expression around a
    column stops the walk with origin `computed`."""

    @field_validator("enabled_cases")
    @classmethod
    def _known_cases(cls, value: list[int]) -> list[int]:
        unknown = sorted(set(value) - set(ALL_CASES))
        if unknown:
            raise ValueError(f"unknown cases {unknown}; known: {list(ALL_CASES)}")
        return value

    @field_validator("fail_on")
    @classmethod
    def _known_statuses(cls, value: list[str]) -> list[str]:
        return parse_statuses(value)


def parse_statuses(values: list[str] | str) -> list[str]:
    """Statuses from a list or a comma-separated string; `none` (or nothing) means none.

    Raises ValueError on an unknown status.
    """
    items = values.split(",") if isinstance(values, str) else values
    out = [s.strip().lower() for s in items if s.strip() and s.strip().lower() != "none"]
    unknown = [s for s in out if s not in STATUSES]
    if unknown:
        raise ValueError(f"unknown status {', '.join(unknown)}; known: {', '.join(STATUSES)}")
    return list(dict.fromkeys(out))


def load_config(path: Path | None) -> TripwireConfig:
    """Load `path`; with no path, load `tripwire.yml` from the working directory if present."""
    if path is None:
        default = Path(DEFAULT_CONFIG_FILE)
        if not default.exists():
            return TripwireConfig()
        path = default
    if not path.exists():
        raise ConfigError(f"{path} not found")
    try:
        with path.open() as f:
            data = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{path} is not valid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping at the top level")
    try:
        return TripwireConfig.model_validate(data)
    except ValidationError as e:
        raise ConfigError(f"{path}: {e}") from e
