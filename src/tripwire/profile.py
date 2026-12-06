"""Data profile for case 2: how many join keys of a relation repeat.

For one join side the profile groups the input relation by the join key and counts the keys
that occur once (`uniques`) and more than once (`duplicates`), NULL keys excluded:

    with _tw_g0 as (
        select k1, k2, count(*) as _tw_cnt
        from <input relation or CTE>
        where k1 is not null and k2 is not null
        group by k1, k2
    )
    select 0 as _tw_id, count_if(_tw_cnt > 1) as duplicates, count_if(_tw_cnt = 1) as uniques
    from _tw_g0

The query is built with sqlglot for the target dialect. All join sides of one model go into one
query (`union all`, one `_tw_id` per side), and results are cached per input and key for the
whole scan.

Backends run the query: `DuckDBBackend` opens the DuckDB file of the active dbt target
read-only; `DbtShowBackend` runs `dbt show --inline` through the project's own dbt connection,
so no credentials are configured for tripwire.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml
from sqlglot import exp

_CNT = "_tw_cnt"
_ID = "_tw_id"
_GROUPED = "_tw_g"


class ProfileUnavailable(Exception):
    """The profile cannot connect; tripwire falls back to tests and SQL shape."""


class ProfileQueryError(Exception):
    """A profile query failed (relation missing, not built, unsupported SQL)."""


@dataclass(frozen=True)
class ProfileCounts:
    duplicates: int
    """Distinct non-NULL keys that occur more than once."""
    uniques: int
    """Distinct non-NULL keys that occur once."""

    @property
    def has_data(self) -> bool:
        return self.duplicates + self.uniques > 0

    @property
    def dup_ratio(self) -> float | None:
        """`duplicates / (duplicates + uniques)`; None when there are no non-NULL keys."""
        total = self.duplicates + self.uniques
        return self.duplicates / total if total else None


@dataclass(frozen=True)
class ProfileTarget:
    """One join side to measure: an input relation and its key columns."""

    relation: exp.Expr
    """A table (physical relation, or the name of a CTE in `ctes`) or a subquery."""
    keys: tuple[str, ...]
    """Key column names as the relation outputs them (normalized for the dialect)."""
    ctes: tuple[exp.CTE, ...] = ()
    """The CTEs the relation needs, in definition order."""
    shares_root_with: bool = True
    """All of `ctes` come from the model's top-level `WITH`, so the target can be batched
    with the model's other targets under that `WITH`."""
    label: str = field(default="", compare=False)


def _source(relation: exp.Expr) -> exp.Expr:
    relation = relation.copy()
    if isinstance(relation, exp.Table):
        relation.set("alias", None)
        return relation
    if isinstance(relation, exp.Subquery):
        relation.set("alias", exp.TableAlias(this=exp.to_identifier("_tw_in")))
        return relation
    if isinstance(relation, exp.Query):
        return relation.subquery("_tw_in")
    raise TypeError(f"cannot profile {type(relation).__name__}")


def _grouped(target: ProfileTarget) -> exp.Select:
    keys = [exp.column(k, quoted=True) for k in target.keys]
    not_null = [exp.Not(this=exp.Is(this=k.copy(), expression=exp.Null())) for k in keys]
    return (
        exp.select(*[k.copy() for k in keys], exp.alias_(exp.Count(this=exp.Star()), _CNT))
        .from_(_source(target.relation))
        .where(exp.and_(*not_null))
        .group_by(*[k.copy() for k in keys])
    )


def _counts_select(index: int) -> exp.Select:
    cnt = exp.column(_CNT)
    return exp.select(
        exp.alias_(exp.Literal.number(index), _ID),
        exp.alias_(
            exp.CountIf(this=exp.GT(this=cnt.copy(), expression=exp.Literal.number(1))),
            "duplicates",
        ),
        exp.alias_(
            exp.CountIf(this=exp.EQ(this=cnt.copy(), expression=exp.Literal.number(1))), "uniques"
        ),
    ).from_(f"{_GROUPED}{index}")


def build_profile_query(
    targets: Sequence[ProfileTarget], ctes: Sequence[exp.CTE] = ()
) -> exp.Query:
    """One query that measures all `targets`; row `i` (column `_tw_id`) is `targets[i]`.

    `ctes` go first in the `WITH` clause; each target adds a grouped CTE `_tw_g<i>`.
    """
    if not targets:
        raise ValueError("no targets")
    with_ctes = [cte.copy() for cte in ctes]
    for i, target in enumerate(targets):
        with_ctes.append(
            exp.CTE(
                this=_grouped(target),
                alias=exp.TableAlias(this=exp.to_identifier(f"{_GROUPED}{i}")),
            )
        )
    query: exp.Query = _counts_select(0)
    for i in range(1, len(targets)):
        query = exp.union(query, _counts_select(i), distinct=False)
    query.set("with_", exp.With(expressions=with_ctes))
    return query


class Backend(Protocol):
    description: str

    def fetch(self, sql: str) -> list[tuple[Any, ...]]:
        """Run `sql` and return its rows; raise `ProfileQueryError` on failure."""
        ...

    def close(self) -> None: ...


class Profiler:
    """Builds, batches and caches profile queries for one scan."""

    def __init__(self, backend: Backend, dialect: str) -> None:
        self.backend = backend
        self.dialect = dialect
        self.queries = 0
        self._cache: dict[str, ProfileCounts | None] = {}

    def cache_key(self, target: ProfileTarget) -> str:
        return build_profile_query([target], target.ctes).sql(dialect=self.dialect)

    def counts(self, target: ProfileTarget) -> ProfileCounts | None:
        """Counts for `target` (from the cache when known); None when the query fails."""
        key = self.cache_key(target)
        if key not in self._cache:
            self._run([target], target.ctes, [key])
        return self._cache.get(key)

    def prefetch(self, targets: Sequence[ProfileTarget], root_ctes: Sequence[exp.CTE]) -> None:
        """Measure all uncached `targets` of one model, in one query where possible.

        Targets that need only the model's top-level CTEs share one query under that `WITH`;
        the others are measured one by one.
        """
        batch: list[ProfileTarget] = []
        keys: list[str] = []
        single: list[tuple[ProfileTarget, str]] = []
        for target in targets:
            key = self.cache_key(target)
            if key in self._cache or key in keys:
                continue
            if target.shares_root_with:
                batch.append(target)
                keys.append(key)
            else:
                single.append((target, key))
        if batch:
            with_root = any(t.ctes for t in batch)
            if not self._run(batch, root_ctes if with_root else (), keys) and len(batch) > 1:
                # One bad input should not cost the others their profile.
                for target, key in zip(batch, keys, strict=True):
                    self._run([target], target.ctes, [key])
        for target, key in single:
            self._run([target], target.ctes, [key])

    def _run(
        self, targets: Sequence[ProfileTarget], ctes: Sequence[exp.CTE], keys: Sequence[str]
    ) -> bool:
        sql = build_profile_query(targets, ctes).sql(dialect=self.dialect)
        self.queries += 1
        try:
            rows = self.backend.fetch(sql)
        except ProfileQueryError:
            for key in keys:
                self._cache.setdefault(key, None)
            return False
        by_id = {int(row[0]): row for row in rows}
        for i, key in enumerate(keys):
            row = by_id.get(i)
            self._cache[key] = (
                ProfileCounts(int(row[1] or 0), int(row[2] or 0)) if row is not None else None
            )
        return True

    def close(self) -> None:
        self.backend.close()


# ----------------------------------------------------------------------- backends


class DuckDBBackend:
    """Runs profile queries on a DuckDB file opened read-only.

    The file's catalog name is its stem, which is also the database name dbt-duckdb writes
    into the relation names.
    """

    def __init__(self, path: Path) -> None:
        try:
            import duckdb
        except ImportError as e:  # pragma: no cover - duckdb ships with dbt-duckdb
            raise ProfileUnavailable("the `duckdb` package is not installed") from e
        if not path.exists():
            raise ProfileUnavailable(f"{path} not found")
        self._duckdb: Any = duckdb
        try:
            self._con: Any = duckdb.connect(str(path), read_only=True)
        except duckdb.Error as e:
            raise ProfileUnavailable(f"cannot open {path} read-only: {e}") from e
        self.description = f"duckdb {path}"

    def fetch(self, sql: str) -> list[tuple[Any, ...]]:
        try:
            rows: list[tuple[Any, ...]] = self._con.execute(sql).fetchall()
        except self._duckdb.Error as e:
            raise ProfileQueryError(str(e)) from e
        return rows

    def close(self) -> None:
        self._con.close()


@contextmanager
def _working_dir(path: Path) -> Iterator[None]:
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class DbtShowBackend:
    """Runs profile queries with `dbt show --inline` through the project's dbt connection.

    Works for every adapter (Snowflake included) with the credentials dbt already uses. dbt
    runs in the project directory, as it does on the command line.
    """

    def __init__(
        self, project_dir: Path, profiles_dir: Path | None = None, target: str | None = None
    ) -> None:
        try:
            from dbt.cli.main import dbtRunner
        except ImportError as e:
            raise ProfileUnavailable("dbt-core is not installed in this environment") from e
        self._runner: Any = dbtRunner()
        # dbt show writes manifest.json and logs; keep them away from the project's target/,
        # which holds the artifacts tripwire is reading.
        self._scratch = tempfile.TemporaryDirectory(prefix="tripwire-dbt-")
        self.project_dir = project_dir.resolve()
        self.profiles_dir = profiles_dir.resolve() if profiles_dir else None
        self.target = target
        self.description = f"dbt show ({self.project_dir})"

    def fetch(self, sql: str) -> list[tuple[Any, ...]]:
        args = [
            "show",
            "--inline",
            "{% raw %}" + sql + "{% endraw %}",
            "--limit",
            "-1",
            "--project-dir",
            str(self.project_dir),
            "--target-path",
            self._scratch.name,
            "--log-path",
            self._scratch.name,
            "--quiet",
            "--log-level",
            "none",
            "--log-level-file",
            "none",
        ]
        if self.profiles_dir is not None:
            args += ["--profiles-dir", str(self.profiles_dir)]
        if self.target is not None:
            args += ["--target", self.target]
        with _working_dir(self.project_dir):
            result = self._runner.invoke(args)
        if not result.success or result.result is None:
            raise ProfileQueryError(str(result.exception or "dbt show failed"))
        table = result.result.results[0].agate_table
        return [tuple(row) for row in table.rows]

    def close(self) -> None:
        self._scratch.cleanup()


# ------------------------------------------------------------- dbt profile lookup

_ENV_VAR = re.compile(
    r"""\{\{\s*env_var\(\s*(['"])(?P<name>[^'"]+)\1\s*(?:,\s*(['"])(?P<default>[^'"]*)\3\s*)?\)\s*\}\}"""
)


def _render(value: Any) -> Any:
    """Render `{{ env_var('X', 'default') }}`; other Jinja is left as is."""
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            name, default = m.group("name"), m.group("default")
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            raise ProfileUnavailable(f"env var {name} is not set")

        return _ENV_VAR.sub(sub, value)
    return value


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open() as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ProfileUnavailable(f"cannot read {path}: {e}") from e
    if not isinstance(data, dict):
        raise ProfileUnavailable(f"{path}: expected a mapping")
    return data


def find_profiles_dir(project_dir: Path, profiles_dir: Path | None = None) -> Path:
    """Where dbt looks for profiles.yml: the flag, `DBT_PROFILES_DIR`, the project, `~/.dbt`."""
    if profiles_dir is not None:
        return profiles_dir
    if os.environ.get("DBT_PROFILES_DIR"):
        return Path(os.environ["DBT_PROFILES_DIR"])
    if (project_dir / "profiles.yml").exists():
        return project_dir
    return Path.home() / ".dbt"


def dbt_target_output(
    project_dir: Path, profiles_dir: Path | None = None, target: str | None = None
) -> dict[str, Any]:
    """The `outputs` entry of the active target in profiles.yml (env vars rendered)."""
    project = _read_yaml(project_dir / "dbt_project.yml")
    profile_name = _render(project.get("profile"))
    if not profile_name:
        raise ProfileUnavailable(f"{project_dir / 'dbt_project.yml'} names no profile")
    path = find_profiles_dir(project_dir, profiles_dir) / "profiles.yml"
    profile = _read_yaml(path).get(profile_name)
    if not isinstance(profile, dict):
        raise ProfileUnavailable(f"profile {profile_name} not found in {path}")
    target_name = target or os.environ.get("DBT_TARGET") or _render(profile.get("target"))
    output = (profile.get("outputs") or {}).get(target_name)
    if not isinstance(output, dict):
        raise ProfileUnavailable(f"target {target_name} not found in profile {profile_name}")
    return {k: _render(v) for k, v in output.items()}


def duckdb_path_from_profile(
    project_dir: Path, profiles_dir: Path | None = None, target: str | None = None
) -> Path:
    """The DuckDB file of the active dbt target; a relative path is taken from the project."""
    output = dbt_target_output(project_dir, profiles_dir, target)
    if output.get("type") != "duckdb":
        raise ProfileUnavailable(f"active target is {output.get('type')}, not duckdb")
    raw = str(output.get("path") or ":memory:")
    if raw == ":memory:" or "://" in raw or raw.startswith("md:"):
        raise ProfileUnavailable(f"DuckDB path {raw} is not a local file")
    path = Path(raw).expanduser()
    return path if path.is_absolute() else project_dir / path


def open_backend(
    adapter_type: str | None,
    project_dir: Path,
    *,
    profiles_dir: Path | None = None,
    target: str | None = None,
    duckdb_path: Path | None = None,
) -> Backend:
    """The backend for the project's adapter; raises `ProfileUnavailable`."""
    if duckdb_path is not None:
        return DuckDBBackend(duckdb_path)
    if adapter_type == "duckdb":
        return DuckDBBackend(duckdb_path_from_profile(project_dir, profiles_dir, target))
    return DbtShowBackend(project_dir, profiles_dir, target)
