"""`tripwire.yml`: settings the team tunes without a code change.

Phase 3 reads what join cardinality needs, Phase 4 the NULL-preserving allowlist of the
upstream walk. Phase 7 adds the remaining settings.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_CONFIG_FILE = "tripwire.yml"

# Generic tests that prove uniqueness, mapped to the kwarg that lists the columns.
# `column_name` means the column the test is attached to.
DEFAULT_UNIQUENESS_TESTS: dict[str, str] = {
    "unique": "column_name",
    "dbt_utils.unique_combination_of_columns": "combination_of_columns",
    "dbt_expectations.expect_column_values_to_be_unique": "column_name",
    "dbt_expectations.expect_compound_columns_to_be_unique": "column_list",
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


class ConfigError(Exception):
    """tripwire.yml cannot be read or is invalid."""


class TripwireConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    almost_unique_max_dup_ratio: float = Field(default=0.01, ge=0, le=1)
    """Data profile (case 2): a join side is "one" when duplicated keys / all distinct keys
    (NULL keys excluded) is at most this."""

    uniqueness_tests: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_UNIQUENESS_TESTS))
    """Test name (`namespace.name` for package tests) -> kwarg holding the key columns."""

    null_preserving_functions: list[str] = Field(
        default_factory=lambda: list(DEFAULT_NULL_PRESERVING_FUNCTIONS)
    )
    """Upstream walk (Phase 4): functions it continues through. Any other expression around a
    column stops the walk with origin `computed`."""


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
