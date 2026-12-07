"""`tripwire init`: add tripwire to an existing dbt project.

Run from the dbt project root. Reads `dbt_project.yml`, the latest `manifest.json` and the
project's dbt profile, detects the kind of project and writes two files next to
`dbt_project.yml`:

- `tripwire.yml` with the detected `dialect` and `semantics`,
- an empty `tripwire_exceptions.yml`.

Nothing else in the project changes, so deleting the two files removes tripwire. With
`--ci github` it also writes `.github/workflows/tripwire.yml` from a template for the project
kind.

| Kind | Detected when | `dialect` | `semantics` |
| --- | --- | --- | --- |
| duckdb | manifest adapter `duckdb`, no Snowflake target in the profile | duckdb | duckdb |
| snowflake | manifest adapter `snowflake`, no DuckDB target | snowflake | snowflake |
| dual | the profile has DuckDB and Snowflake targets | from each manifest | snowflake |
| other | any other adapter (not tested) | the adapter | snowflake |
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from tripwire.artifacts import ArtifactError, check_manifest_version
from tripwire.config import DEFAULT_CONFIG_FILE, DEFAULT_FAIL_ON, Semantics
from tripwire.exceptions import DEFAULT_EXCEPTIONS_FILE
from tripwire.profile import ProfileUnavailable, _read_yaml, _render, find_profiles_dir

Kind = Literal["duckdb", "snowflake", "dual", "other"]
CiKind = Literal["github"]

SUPPORTED_DIALECTS = ("duckdb", "snowflake")
WORKFLOW_PATH = Path(".github/workflows/tripwire.yml")


class InitError(Exception):
    """The project cannot be set up; the message says what to do."""


@dataclass(frozen=True)
class DbtProject:
    path: Path
    name: str
    profile: str | None
    target_path: str
    """`target-path` of dbt_project.yml (or `DBT_TARGET_PATH`), relative to the project."""

    @property
    def manifest(self) -> Path:
        return self.path / self.target_path / "manifest.json"


def read_dbt_project(project_dir: Path) -> DbtProject:
    path = project_dir / "dbt_project.yml"
    if not path.exists():
        raise InitError(f"{path} not found: run `tripwire init` in the root of a dbt project")
    try:
        data = _read_yaml(path)
    except ProfileUnavailable as e:
        raise InitError(str(e)) from e
    target_path = os.environ.get("DBT_TARGET_PATH") or data.get("target-path") or "target"
    try:
        profile = _render(data.get("profile"))
        target_path = str(_render(target_path))
    except ProfileUnavailable:
        profile = data.get("profile")
    return DbtProject(
        path=project_dir,
        name=str(data.get("name") or project_dir.name),
        profile=str(profile) if profile else None,
        target_path=target_path,
    )


def profile_targets(
    project_dir: Path, profile: str | None, profiles_dir: Path | None = None
) -> dict[str, str]:
    """Target name -> adapter type of the project's profile; empty when it cannot be read."""
    if not profile:
        return {}
    path = find_profiles_dir(project_dir, profiles_dir) / "profiles.yml"
    if not path.exists():
        return {}
    try:
        entry = _read_yaml(path).get(profile)
    except ProfileUnavailable:
        return {}
    if not isinstance(entry, dict):
        return {}
    out: dict[str, str] = {}
    for name, output in (entry.get("outputs") or {}).items():
        if isinstance(output, dict) and output.get("type"):
            try:
                out[str(name)] = str(_render(output["type"]))
            except ProfileUnavailable:
                continue
    return out


@dataclass
class Detection:
    dialect: str
    semantics: Semantics
    kind: Kind
    adapter_type: str | None = None
    targets: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def target_of(self, adapter: str) -> str | None:
        """The first profile target of `adapter`, e.g. the DuckDB target of a dual project."""
        return next((name for name, kind in self.targets.items() if kind == adapter), None)


def detect(
    adapter_type: str | None,
    targets: dict[str, str],
    dialect: str | None = None,
    semantics: Semantics | None = None,
) -> Detection:
    """Decide dialect, semantics and project kind from the manifest and the profile."""
    chosen = dialect or adapter_type
    if not chosen:
        raise InitError(
            "cannot detect the SQL dialect: no manifest.json (run `dbt compile`) and no --dialect"
        )
    types = set(targets.values()) | ({adapter_type} if adapter_type else set())
    notes: list[str] = []
    kind: Kind
    if {"duckdb", "snowflake"} <= types:
        kind = "dual"
    elif chosen in SUPPORTED_DIALECTS:
        kind = "duckdb" if chosen == "duckdb" else "snowflake"
    else:
        kind = "other"
        notes.append(
            f"dialect {chosen} is not tested; tripwire is built for {', '.join(SUPPORTED_DIALECTS)}"
        )
    if semantics is None:
        semantics = "duckdb" if kind == "duckdb" else "snowflake"
    return Detection(chosen, semantics, kind, adapter_type, dict(targets), notes)


def render_config(detection: Detection, source: str, today: date) -> str:
    """tripwire.yml for the detected project, with comments."""
    lines = [
        f"# tripwire configuration, written by `tripwire init` on {today.isoformat()}.",
        f"# Detected from {source}.",
        "",
    ]
    if detection.kind == "dual":
        lines += [
            "# dialect: not set, so each manifest's adapter_type decides (duckdb in PRs,",
            "# snowflake on schedule). `--dialect` overrides it for one run.",
        ]
    else:
        lines += [
            "# SQL dialect of the compiled SQL. `--dialect` overrides it.",
            f"dialect: {detection.dialect}",
        ]
    lines += [
        "",
        "# Whose NULL rules apply where DuckDB and Snowflake differ (case 44). duckdb: CONCAT",
        "# skips NULL, only || is reported. snowflake: CONCAT returns NULL on a NULL argument,",
        "# CONCAT and || are reported. A project that runs on Snowflake anywhere uses snowflake.",
        f"semantics: {detection.semantics}",
        "",
        "# Statuses that make `tripwire scan` exit 1. `--fail-on` overrides it.",
        f"fail_on: [{', '.join(DEFAULT_FAIL_ON)}]",
        "",
        "# More settings (see the README): enabled_cases, almost_unique_max_dup_ratio,",
        "# not_null_tests, uniqueness_tests, relationship_tests, null_preserving_functions.",
    ]
    return "\n".join(lines) + "\n"


EXCEPTIONS_TEMPLATE = """\
# Findings the team accepts (see the README: Exceptions and baseline). Each entry needs a
# `case`, a `model` and a `reason`; `column`, `fingerprint`, `owner` and `expires` are optional.
# `tripwire baseline` appends every current failing finding here.
exceptions:
"""


# ------------------------------------------------------------------ CI workflow


def git_root(path: Path) -> Path | None:
    try:
        done = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=path,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return Path(done.stdout.strip()) if done.returncode == 0 and done.stdout.strip() else None


_UV_SETUP = """\
      - uses: astral-sh/setup-uv@v10
        with:
          enable-cache: true

      - name: Install
        run: uv sync --locked
"""

_PIP_SETUP = """\
      - uses: actions/setup-python@v6
        with:
          python-version: "3.11"

      # {requirements} must list dbt-core, the dbt adapter(s) and dbt-tripwire.
      - name: Install
        run: pip install -r {requirements}
"""

_DUCKDB_PROFILE_STEP = """\
      # A dbt profile for CI: an empty DuckDB file, no credentials.
      - name: dbt profile (DuckDB)
        run: |
          mkdir -p "$RUNNER_TEMP/dbt"
          cat > "$RUNNER_TEMP/dbt/profiles.yml" <<'EOF'
          {profile}:
            target: tripwire_ci
            outputs:
              tripwire_ci:
                type: duckdb
                path: tripwire_ci.duckdb
                threads: 4
          EOF
          echo "DBT_PROFILES_DIR=$RUNNER_TEMP/dbt" >> "$GITHUB_ENV"
"""

_SNOWFLAKE_PROFILE_STEP = """\
      # A dbt profile for CI from the repository secrets (key-pair auth).
      - name: dbt profile (Snowflake)
        run: |
          mkdir -p "$RUNNER_TEMP/dbt-snowflake"
          cat > "$RUNNER_TEMP/dbt-snowflake/profiles.yml" <<'EOF'
          {profile}:
            target: tripwire_ci
            outputs:
              tripwire_ci:
                type: snowflake
                account: "{{{{ env_var('SNOWFLAKE_ACCOUNT') }}}}"
                user: "{{{{ env_var('SNOWFLAKE_USER') }}}}"
                private_key: "{{{{ env_var('SNOWFLAKE_PRIVATE_KEY') }}}}"
                role: "{{{{ env_var('SNOWFLAKE_ROLE') }}}}"
                warehouse: "{{{{ env_var('SNOWFLAKE_WAREHOUSE') }}}}"
                database: "{{{{ env_var('SNOWFLAKE_DATABASE') }}}}"
                schema: "{{{{ env_var('SNOWFLAKE_SCHEMA') }}}}"
                threads: 4
          EOF
          echo "DBT_PROFILES_DIR=$RUNNER_TEMP/dbt-snowflake" >> "$GITHUB_ENV"
"""

_SNOWFLAKE_SECRETS = (
    "SNOWFLAKE_ACCOUNT",
    "SNOWFLAKE_USER",
    "SNOWFLAKE_PRIVATE_KEY",
    "SNOWFLAKE_ROLE",
    "SNOWFLAKE_WAREHOUSE",
    "SNOWFLAKE_DATABASE",
    "SNOWFLAKE_SCHEMA",
)


def render_workflow(
    detection: Detection,
    project: DbtProject,
    repo_root: Path,
    profiles_dir: Path | None = None,
) -> str:
    """The GitHub Actions workflow for the project kind (`templates/github/<kind>.yml`)."""
    kind = detection.kind
    if kind == "other":
        raise InitError(
            f"no CI template for dialect {detection.dialect}; templates exist for duckdb,"
            " snowflake and dual (duckdb + snowflake) projects"
        )
    template = resources.files("tripwire").joinpath(f"templates/github/{kind}.yml").read_text()
    project_dir = project.path.resolve()
    workdir = project_dir.relative_to(repo_root.resolve()).as_posix() or "."
    if (repo_root / "uv.lock").exists():
        setup, run = _UV_SETUP, "uv run "
    else:
        rel = Path(_relpath(repo_root / "requirements.txt", project_dir)).as_posix()
        setup, run = _PIP_SETUP.format(requirements=rel), ""
    profile = project.profile or project.name
    # DuckDB: the project's own profiles.yml when it is in the repository (its target may need
    # extensions or attached files), else a minimal one on an empty DuckDB file.
    target = ""
    profile_step = ""
    committed = (find_profiles_dir(project_dir, profiles_dir) / "profiles.yml").resolve()
    duckdb_target = detection.target_of("duckdb")
    if committed.is_relative_to(repo_root.resolve()) and committed.exists() and duckdb_target:
        target = f" --target {duckdb_target}"
        if committed.parent != project_dir:
            target += f" --profiles-dir {_relpath(committed.parent, project_dir)}"
    else:
        profile_step = _DUCKDB_PROFILE_STEP.format(profile=profile)
    env = "\n".join(f"      {name}: ${{{{ secrets.{name} }}}}" for name in _SNOWFLAKE_SECRETS)
    values = {
        "WORKDIR": workdir,
        "SETUP": setup.rstrip("\n") + "\n",
        "RUN": run,
        "TARGET": target,
        "PROFILE_STEP": profile_step,
        "SNOWFLAKE_PROFILE_STEP": _SNOWFLAKE_PROFILE_STEP.format(profile=profile),
        "SNOWFLAKE_ENV": env,
        "EXCEPTIONS": DEFAULT_EXCEPTIONS_FILE,
    }
    for key, value in values.items():
        template = template.replace(f"@@{key}@@", value)
    return template


def _relpath(path: Path, start: Path) -> str:
    return os.path.relpath(path.resolve(), start.resolve())


# ------------------------------------------------------------------ the command


@dataclass
class InitResult:
    detection: Detection
    written: list[Path] = field(default_factory=list)
    kept: list[Path] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _write(path: Path, text: str, force: bool, result: InitResult) -> None:
    if path.exists() and not force:
        result.kept.append(path)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    result.written.append(path)


def init_project(
    project_dir: Path,
    *,
    manifest: Path | None = None,
    dialect: str | None = None,
    semantics: Semantics | None = None,
    profiles_dir: Path | None = None,
    ci: CiKind | None = None,
    force: bool = False,
    today: date | None = None,
) -> InitResult:
    """Detect the project and write tripwire.yml, the exceptions file and (with `ci`) the
    workflow. Existing files are kept unless `force`; the exceptions file is never replaced."""
    project = read_dbt_project(project_dir)
    manifest_path = manifest or project.manifest
    adapter_type: str | None = None
    sources: list[str] = []
    notes: list[str] = []
    if manifest_path.exists():
        try:
            with manifest_path.open() as f:
                metadata: dict[str, Any] = (json.load(f) or {}).get("metadata") or {}
        except (OSError, json.JSONDecodeError) as e:
            raise InitError(f"cannot read {manifest_path}: {e}") from e
        try:
            check_manifest_version(metadata, manifest_path)
        except ArtifactError as e:
            raise InitError(str(e)) from e
        adapter_type = metadata.get("adapter_type")
        sources.append(f"{_display(manifest_path, project_dir)} (adapter_type: {adapter_type})")
    elif dialect is None:
        raise InitError(f"{manifest_path} not found: run `dbt compile` first, or pass --dialect")
    else:
        notes.append(f"{manifest_path} not found; run `dbt compile` before `tripwire scan`")
    targets = profile_targets(project_dir, project.profile, profiles_dir)
    if targets:
        listed = ", ".join(f"{name}={kind}" for name, kind in targets.items())
        sources.append(f"profiles.yml (profile {project.profile}: {listed})")
    if dialect:
        sources.append(f"--dialect {dialect}")
    if semantics:
        sources.append(f"--semantics {semantics}")
    detection = detect(adapter_type, targets, dialect, semantics)
    result = InitResult(detection, notes=[*notes, *detection.notes])
    source = " and ".join(sources) or "the command line"
    _write(
        project_dir / DEFAULT_CONFIG_FILE,
        render_config(detection, source, today or date.today()),
        force,
        result,
    )
    _write(project_dir / DEFAULT_EXCEPTIONS_FILE, EXCEPTIONS_TEMPLATE, False, result)
    if ci == "github":
        root = git_root(project_dir) or project_dir
        _write(
            root / WORKFLOW_PATH,
            render_workflow(detection, project, root, profiles_dir),
            force,
            result,
        )
    return result


def _display(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return str(path)
