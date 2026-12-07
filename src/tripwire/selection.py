"""Model selection (`--select`, `--exclude`, `--selector`, `--state`) through `dbt ls`.

Tripwire does not parse dbt's selector syntax: it asks dbt which models match. `dbt ls` runs as
a subprocess in the project directory, with `--target-path` and `--log-path` in a temporary
directory, so it never overwrites `target/manifest.json` (a parsed manifest has no
`compiled_code` and would break the next scan).

The selection only narrows the models the rules run on. Lineage, the test index, the case 2
profile and exceptions still see the whole manifest, so a finding in a selected model is
reported exactly as in a full scan.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from tripwire.artifacts import Node

DBT_LS_TIMEOUT = 600
"""Seconds; `dbt ls` parses the whole project, which can take a while on a large one."""


class SelectionError(Exception):
    """`dbt ls` could not resolve the selection."""


@dataclass(frozen=True)
class SelectionArgs:
    """The selector options as given on the command line."""

    select: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    selector: str | None = None
    state: Path | None = None
    changed_only: bool = False
    """`--changed-only`: select the `.sql` files staged in git (`path:` selectors)."""

    @property
    def active(self) -> bool:
        """True when any option narrows the scan (`--state` alone does not)."""
        return bool(self.select or self.exclude or self.selector or self.changed_only)

    def describe(self) -> str:
        """The options as dbt flags, e.g. `--select fct_orders --exclude tag:x`."""
        parts: list[str] = []
        if self.changed_only:
            parts.append("--changed-only")
        if self.select:
            parts.append("--select " + " ".join(self.select))
        if self.exclude:
            parts.append("--exclude " + " ".join(self.exclude))
        if self.selector:
            parts.append(f"--selector {self.selector}")
        if self.state is not None:
            parts.append(f"--state {self.state}")
        return " ".join(parts)

    def to_json(self) -> dict[str, object]:
        return {
            "select": list(self.select),
            "exclude": list(self.exclude),
            "selector": self.selector,
            "state": str(self.state) if self.state is not None else None,
            "changed_only": self.changed_only,
        }


def split_selectors(values: Sequence[str] | None) -> tuple[str, ...]:
    """`--select "a b" --select c` -> (a, b, c): dbt takes space-separated selectors."""
    return tuple(part for value in values or () for part in value.split())


def changed_sql_files(project_dir: Path) -> list[str]:
    """`.sql` files staged in git (added, copied, modified, renamed), relative to the project.

    What a pre-commit hook sees; deleted files are left out, as there is nothing to scan.
    """
    git = shutil.which("git")
    if git is None:
        raise SelectionError("--changed-only needs git: `git` is not on PATH")
    command = [
        git,
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "--relative",
        "--",
        "*.sql",
    ]
    try:
        done = subprocess.run(
            command, cwd=project_dir, capture_output=True, text=True, check=False, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SelectionError(f"git diff failed: {e}") from e
    if done.returncode != 0:
        raise SelectionError(f"--changed-only: git diff failed: {done.stderr.strip()}")
    return sorted(line.strip() for line in done.stdout.splitlines() if line.strip())


def stale_files(project_dir: Path, files: Sequence[str], manifest: Path) -> list[str]:
    """Of `files` (relative to the project), those modified after `manifest` was written.

    The scan reads the compiled SQL in the manifest, so a change made after `dbt compile` is
    not seen yet; a pre-commit hook warns about it.
    """
    try:
        written = manifest.stat().st_mtime
    except OSError:
        return []
    out = []
    for file in files:
        try:
            if (project_dir / file).stat().st_mtime > written:
                out.append(file)
        except OSError:
            continue
    return out


def changed_selectors(files: Sequence[str]) -> tuple[str, ...]:
    """`path:` selectors for changed files, e.g. `path:models/marts/fct_orders.sql`."""
    return tuple(f"path:{file}" for file in files)


def uses_state(args: SelectionArgs) -> bool:
    """True when a `--select`/`--exclude` selector compares against `--state`."""
    return any(
        "state:" in part or part.startswith(("result:", "source_status:"))
        for part in (*args.select, *args.exclude)
    )


def dbt_ls_command(
    args: SelectionArgs,
    scratch: Path,
    profiles_dir: Path | None = None,
    target: str | None = None,
    dbt: str = "dbt",
) -> list[str]:
    """The `dbt ls` command line; paths are absolute because dbt runs in the project dir."""
    command = [
        dbt,
        "ls",
        "--resource-type",
        "model",
        "--output",
        "json",
        "--output-keys",
        "unique_id",
        "resource_type",
        "--target-path",
        str(scratch / "target"),
        "--log-path",
        str(scratch / "logs"),
        "--quiet",
        "--no-partial-parse",
    ]
    if args.select:
        command += ["--select", *args.select]
    if args.exclude:
        command += ["--exclude", *args.exclude]
    if args.selector:
        command += ["--selector", args.selector]
    if args.state is not None:
        command += ["--state", str(args.state.resolve())]
    if profiles_dir is not None:
        command += ["--profiles-dir", str(profiles_dir.resolve())]
    if target is not None:
        command += ["--target", target]
    return command


def parse_ls_output(stdout: str) -> set[str]:
    """unique_ids of the models in `dbt ls --output json` output (one JSON object per line).

    Lines that are not JSON objects (log lines dbt prints despite `--quiet`) are skipped.
    """
    selected: set[str] = set()
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        unique_id = item.get("unique_id")
        resource_type = item.get("resource_type", "model")
        if isinstance(unique_id, str) and resource_type == "model":
            selected.add(unique_id)
    return selected


def select_models(
    project_dir: Path,
    profiles_dir: Path | None,
    target: str | None,
    select: Sequence[str] = (),
    exclude: Sequence[str] = (),
    selector: str | None = None,
    state: Path | None = None,
) -> set[str]:
    """unique_ids of the models dbt selects with these options.

    Raises `SelectionError` when dbt is not on `PATH`, a `state:` selector has no `--state`,
    or `dbt ls` fails (the message carries dbt's own output).
    """
    args = SelectionArgs(tuple(select), tuple(exclude), selector, state)
    if uses_state(args) and state is None:
        raise SelectionError(
            "a state: selector needs --state <dir> with the manifest.json to compare against"
            " (e.g. the production run's target/)"
        )
    if state is not None and not (state / "manifest.json").exists():
        raise SelectionError(f"--state {state}: no manifest.json in that directory")
    dbt = shutil.which("dbt")
    if dbt is None:
        raise SelectionError(
            "--select needs dbt: `dbt` is not on PATH (install dbt-core and the adapter in this"
            " environment)"
        )
    with tempfile.TemporaryDirectory(prefix="tripwire-ls-") as scratch:
        command = dbt_ls_command(args, Path(scratch), profiles_dir, target, dbt=dbt)
        try:
            done = subprocess.run(
                command,
                cwd=project_dir,
                capture_output=True,
                text=True,
                timeout=DBT_LS_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SelectionError(f"dbt ls failed: {e}") from e
    if done.returncode != 0:
        output = _dbt_messages(done.stdout, done.stderr)
        raise SelectionError(f"dbt ls failed (exit {done.returncode}):\n{output}")
    return parse_ls_output(done.stdout)


def _dbt_messages(stdout: str, stderr: str) -> str:
    """dbt's error text: stderr and the non-JSON stdout lines (dbt prints errors on stdout)."""
    lines = [line for line in stdout.splitlines() if not line.lstrip().startswith("{")]
    lines += stderr.splitlines()
    text = "\n".join(line.rstrip() for line in lines if line.strip())
    return text or "(no output)"


# ------------------------------------------------------------------------------- scope


@dataclass
class Scope:
    """The models a scan runs its rules on; `selected is None` means the whole project."""

    args: SelectionArgs = field(default_factory=SelectionArgs)
    selected: frozenset[str] | None = None
    """Selected unique_ids that exist in the manifest."""
    unknown: tuple[str, ...] = ()
    """Selected unique_ids that are not in the manifest (manifest older than the project)."""
    total_models: int = 0

    @property
    def full(self) -> bool:
        return self.selected is None

    def contains(self, unique_id: str) -> bool:
        return self.selected is None or unique_id in self.selected

    def to_json(self) -> dict[str, object] | None:
        if self.selected is None:
            return None
        return {
            **self.args.to_json(),
            "selected_models": len(self.selected),
            "total_models": self.total_models,
            "not_in_manifest": list(self.unknown),
        }


def make_scope(args: SelectionArgs, selected: set[str], nodes: Mapping[str, Node]) -> Scope:
    models = {uid for uid, node in nodes.items() if node.resource_type == "model"}
    return Scope(
        args=args,
        selected=frozenset(selected & models),
        unknown=tuple(sorted(uid for uid in selected if uid not in nodes)),
        total_models=len(models),
    )


def ephemeral_consumers(unique_id: str, nodes: Mapping[str, Node]) -> list[str]:
    """Non-ephemeral models an ephemeral model is inlined into (through ephemeral chains)."""
    children: dict[str, list[str]] = {}
    for node in nodes.values():
        for parent in node.depends_on:
            children.setdefault(parent, []).append(node.unique_id)
    out: set[str] = set()
    seen = {unique_id}
    todo = [unique_id]
    while todo:
        for child in children.get(todo.pop(), ()):
            if child in seen:
                continue
            seen.add(child)
            node = nodes[child]
            if node.resource_type != "model":
                continue
            if is_ephemeral(node):
                todo.append(child)
            else:
                out.add(child)
    return sorted(out)


def is_ephemeral(node: Node) -> bool:
    return node.config.get("materialized") == "ephemeral"
