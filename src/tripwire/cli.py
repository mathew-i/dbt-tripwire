"""Command line interface."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Annotated

import typer

from tripwire import __version__
from tripwire.artifacts import ArtifactError, Artifacts, load_artifacts
from tripwire.cardinality import Cardinality
from tripwire.config import ConfigError, load_config
from tripwire.coverage import Coverage
from tripwire.exceptions import (
    DEFAULT_EXCEPTIONS_FILE,
    FAILING_STATUSES,
    ExceptionsError,
    LoadedException,
    Matcher,
    apply_exceptions,
    baseline_entries,
    load_exceptions,
    write_baseline,
)
from tripwire.lineage import Lineage, Origin
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.profile import Profiler, ProfileUnavailable, open_backend
from tripwire.rules import Finding, FindingColumn, detect_models

app = typer.Typer(help="Find SQL patterns in a dbt project that silently return wrong results.")

EXIT_TOOL_ERROR = 2


@app.callback(invoke_without_command=True)
def main(
    version: bool = typer.Option(False, "--version", help="Print the version and exit."),
) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()


# Options shared by `scan` and `baseline`.
ManifestOpt = Annotated[Path, typer.Option("--manifest", help="Path to dbt manifest.json.")]
CatalogOpt = Annotated[Path, typer.Option("--catalog", help="Path to dbt catalog.json.")]
DialectOpt = Annotated[
    str | None,
    typer.Option(
        "--dialect", help="SQL dialect (duckdb, snowflake). Defaults to the manifest adapter type."
    ),
]
ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", help="Path to tripwire.yml. Default: ./tripwire.yml if present."),
]
ExceptionsOpt = Annotated[
    Path | None,
    typer.Option(
        "--exceptions",
        help=f"Path to the exceptions file. Default: {DEFAULT_EXCEPTIONS_FILE} in the project"
        " directory.",
    ),
]
NoProfileOpt = Annotated[
    bool,
    typer.Option(
        "--no-profile",
        help="Do not query the data for join cardinality (case 2); use only tests and SQL shape.",
    ),
]
ProjectDirOpt = Annotated[
    Path | None,
    typer.Option(
        "--project-dir",
        help="dbt project directory, for the profile connection and the exceptions file."
        " Default: the parent of the manifest's directory.",
    ),
]
ProfilesDirOpt = Annotated[
    Path | None,
    typer.Option(
        "--profiles-dir",
        help="Directory of profiles.yml. Default: as dbt (DBT_PROFILES_DIR, project, ~/.dbt).",
    ),
]
TargetOpt = Annotated[
    str | None, typer.Option("--target", help="dbt target for the profile. Default: as dbt.")
]
ProfileDbOpt = Annotated[
    Path | None,
    typer.Option(
        "--profile-db",
        help="DuckDB file to profile in, instead of the one in the active dbt target.",
    ),
]

DEFAULT_MANIFEST = Path("target/manifest.json")
DEFAULT_CATALOG = Path("target/catalog.json")


@dataclass
class ScanResult:
    artifacts: Artifacts
    findings: list[Finding]
    orphaned: list[LoadedException]
    exceptions_path: Path


def _run(
    manifest: Path,
    catalog: Path,
    dialect: str | None,
    config: Path | None,
    exceptions: Path | None,
    no_profile: bool,
    project_dir: Path | None,
    profiles_dir: Path | None,
    target: str | None,
    profile_db: Path | None,
) -> ScanResult:
    """Parse, detect, trace, check coverage and apply exceptions; print the summary lines."""
    project = project_dir or manifest.resolve().parent.parent
    exceptions_path = exceptions or project / DEFAULT_EXCEPTIONS_FILE
    try:
        settings = load_config(config)
        artifacts = load_artifacts(manifest, catalog, dialect)
        exception_set = load_exceptions(exceptions_path, artifacts.nodes)
    except (ArtifactError, ConfigError, ExceptionsError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(EXIT_TOOL_ERROR) from e

    result = parse_artifacts(artifacts)
    typer.echo(f"Dialect: {artifacts.dialect}")
    typer.echo(f"Parsed: {len(result.parsed)}")
    typer.echo(f"Not analyzable: {len(result.not_analyzable)}")
    for item in result.not_analyzable:
        typer.echo(f"  {item.node.unique_id}: {item.reason}")

    profiler: Profiler | None = None
    if no_profile:
        typer.echo("Profile: off (--no-profile)")
    else:
        try:
            backend = open_backend(
                artifacts.adapter_type,
                project,
                profiles_dir=profiles_dir,
                target=target,
                duckdb_path=profile_db,
            )
        except ProfileUnavailable as e:
            typer.echo(f"Profile: unavailable ({e}); case 2 uses tests and SQL shape only")
        else:
            profiler = Profiler(backend, artifacts.dialect)
            typer.echo(f"Profile: {backend.description}")

    cardinality = Cardinality.from_artifacts(
        artifacts, result.parsed, config=settings, profiler=profiler
    )
    lineage = Lineage.from_artifacts(
        artifacts, result.parsed, not_analyzable=result.not_analyzable, config=settings
    )
    stats: Counter[str] = Counter()
    try:
        findings = detect_models(
            result.parsed,
            artifacts.relations,
            make_schema(artifacts.schema, artifacts.dialect),
            artifacts.dialect,
            cardinality=cardinality,
            lineage=lineage,
            stats=stats,
        )
    finally:
        if profiler is not None:
            profiler.close()
    typer.echo(
        f"Joins: {stats['one_side']} with a one side ({stats['not_profiled']} not profiled),"
        f" {stats['many_to_many']} many_to_many"
    )
    if profiler is not None:
        typer.echo(f"Profile queries: {profiler.queries}")
    typer.echo(
        f"Lineage: {lineage.stats['walks']} columns traced,"
        f" {lineage.stats['node_steps']} upstream steps ({lineage.stats['cache_hits']} cached)"
    )

    findings = Coverage(artifacts.tests, settings, artifacts.dialect).apply(findings)
    typer.echo(
        f"Tests: {len(artifacts.tests.tests)} generic tests,"
        f" {len(artifacts.tests.constraints)} constraints indexed"
    )

    matcher = Matcher(exception_set, artifacts.dialect, names=_names(artifacts))
    applied = apply_exceptions(findings, matcher)
    source = str(exceptions_path) if exceptions_path.exists() else "none"
    typer.echo(f"Exceptions: {len(exception_set.entries)} (file: {source})")
    for later, earlier in exception_set.duplicates:
        typer.echo(f"  warning: duplicate exception {later.describe()}, same as {earlier.source}")
    return ScanResult(artifacts, applied.findings, applied.orphaned, exceptions_path)


def _names(artifacts: Artifacts) -> dict[str, str]:
    return {uid: node.name for uid, node in artifacts.nodes.items()}


@app.command()
def scan(
    manifest: ManifestOpt = DEFAULT_MANIFEST,
    catalog: CatalogOpt = DEFAULT_CATALOG,
    dialect: DialectOpt = None,
    config: ConfigOpt = None,
    exceptions: ExceptionsOpt = None,
    no_profile: NoProfileOpt = False,
    project_dir: ProjectDirOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    target: TargetOpt = None,
    profile_db: ProfileDbOpt = None,
) -> None:
    """Parse every model and report the silent-killer patterns found in it."""
    result = _run(
        manifest,
        catalog,
        dialect,
        config,
        exceptions,
        no_profile,
        project_dir,
        profiles_dir,
        target,
        profile_db,
    )
    findings = result.findings
    statuses = Counter(f.status for f in findings)
    failing = sum(n for s, n in statuses.items() if s in FAILING_STATUSES)
    typer.echo(f"Findings: {len(findings)}")
    typer.echo(
        f"Status: {failing} failing ({statuses['missing']} missing,"
        f" {statuses['partially_covered']} partially_covered,"
        f" {statuses['exception_expired']} exception_expired),"
        f" {statuses['weakly_covered']} weakly_covered, {statuses['covered']} covered,"
        f" {statuses['exception']} exception, {len(result.orphaned)} exception_orphaned"
    )
    if findings:
        typer.echo("")
        typer.echo(format_findings(findings))
    if result.orphaned:
        typer.echo("")
        typer.echo("Orphaned exceptions (match no finding; remove them):")
        for loaded in result.orphaned:
            typer.echo(f"  exception_orphaned  {loaded.describe()}")


@app.command()
def baseline(
    manifest: ManifestOpt = DEFAULT_MANIFEST,
    catalog: CatalogOpt = DEFAULT_CATALOG,
    dialect: DialectOpt = None,
    config: ConfigOpt = None,
    exceptions: ExceptionsOpt = None,
    no_profile: NoProfileOpt = False,
    project_dir: ProjectDirOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    target: TargetOpt = None,
    profile_db: ProfileDbOpt = None,
) -> None:
    """Accept every current failing finding (`missing`, `partially_covered`): add it to the
    exceptions file with its fingerprint.

    Existing entries are kept. Findings with an expired exception are not renewed.
    """
    result = _run(
        manifest,
        catalog,
        dialect,
        config,
        exceptions,
        no_profile,
        project_dir,
        profiles_dir,
        target,
        profile_db,
    )
    entries = baseline_entries(result.findings, _names(result.artifacts), date.today())
    write_baseline(result.exceptions_path, entries)
    expired = sum(1 for f in result.findings if f.status == "exception_expired")
    typer.echo(f"Baseline: {len(entries)} exceptions added to {result.exceptions_path}")
    if expired:
        typer.echo(f"  {expired} findings with an expired exception were not renewed")


SNIPPET_WIDTH = 70


def _short(unique_id: str) -> str:
    return unique_id.rsplit(".", 1)[-1]


def format_origins(origins: Sequence[Origin]) -> str:
    """`kind node.column` per origin, e.g. `source orders.amount`; UNION branches joined."""
    return ", ".join(o.describe() for o in origins) or "-"


def format_test(column: FindingColumn) -> str:
    """The column's coverage: status and the nearest test, e.g. `covered: not_null on
    stg_orders.order_id`."""
    coverage = column.coverage
    if coverage is None:
        return "-"
    if len(coverage.paths) > 1:
        # UNION branches: one entry per path, e.g. `missing [covered: …; missing]`.
        parts = []
        for path in coverage.paths:
            hit = path.test or (path.weak[0] if path.weak else None)
            parts.append(f"{path.status}: {hit.describe()}" if hit else path.status)
        return f"{coverage.status} [{'; '.join(parts)}]"
    tests = coverage.tests()
    return f"{coverage.status}: {tests[0].describe()}" if tests else coverage.status


def format_findings(findings: list[Finding]) -> str:
    """A plain text table, one row per finding column."""
    header = (
        "CASE",
        "MODEL",
        "COLUMN",
        "ROLE",
        "READ FROM",
        "ORIGIN",
        "STATUS",
        "TEST",
        "FINGERPRINT",
        "SNIPPET",
        "NOTE",
    )
    rows: list[tuple[str, ...]] = []
    for finding in sorted(findings, key=lambda f: (f.case, f.model, f.snippet)):
        snippet = " ".join(finding.snippet.split())
        if len(snippet) > SNIPPET_WIDTH:
            snippet = snippet[: SNIPPET_WIDTH - 3] + "..."
        note = finding.note
        if finding.exception_reason:
            accepted = f"{finding.status}: {finding.exception_reason}"
            note = f"{note}; {accepted}" if note else accepted
        for column in finding.columns:
            rows.append(
                (
                    str(finding.case),
                    _short(finding.model),
                    column.column,
                    column.role,
                    _short(column.relation),
                    format_origins(column.origins),
                    finding.status,
                    format_test(column),
                    finding.fingerprint,
                    snippet,
                    note,
                )
            )
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip()
        for row in [header, *rows]
    ]
    return "\n".join(lines)
