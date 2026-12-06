"""Command line interface."""

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import typer

from tripwire import __version__
from tripwire.artifacts import ArtifactError, load_artifacts
from tripwire.cardinality import Cardinality
from tripwire.config import ConfigError, load_config
from tripwire.lineage import Lineage, Origin
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.profile import Profiler, ProfileUnavailable, open_backend
from tripwire.rules import Finding, detect_models

app = typer.Typer(help="Find SQL patterns in a dbt project that silently return wrong results.")

EXIT_TOOL_ERROR = 2


@app.callback(invoke_without_command=True)
def main(
    version: bool = typer.Option(False, "--version", help="Print the version and exit."),
) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()


@app.command()
def scan(
    manifest: Annotated[Path, typer.Option("--manifest", help="Path to dbt manifest.json.")] = Path(
        "target/manifest.json"
    ),
    catalog: Annotated[Path, typer.Option("--catalog", help="Path to dbt catalog.json.")] = Path(
        "target/catalog.json"
    ),
    dialect: Annotated[
        str | None,
        typer.Option(
            "--dialect",
            help="SQL dialect (duckdb, snowflake). Defaults to the manifest adapter type.",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to tripwire.yml. Default: ./tripwire.yml if present."),
    ] = None,
    no_profile: Annotated[
        bool,
        typer.Option(
            "--no-profile",
            help="Do not query the data for join cardinality (case 2);"
            " use only tests and SQL shape.",
        ),
    ] = False,
    project_dir: Annotated[
        Path | None,
        typer.Option(
            "--project-dir",
            help="dbt project directory, for the profile connection. Default: the parent of the"
            " manifest's directory.",
        ),
    ] = None,
    profiles_dir: Annotated[
        Path | None,
        typer.Option(
            "--profiles-dir",
            help="Directory of profiles.yml. Default: as dbt (DBT_PROFILES_DIR, project, ~/.dbt).",
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="dbt target for the profile. Default: as dbt."),
    ] = None,
    profile_db: Annotated[
        Path | None,
        typer.Option(
            "--profile-db",
            help="DuckDB file to profile in, instead of the one in the active dbt target.",
        ),
    ] = None,
) -> None:
    """Parse every model and report the silent-killer patterns found in it."""
    try:
        settings = load_config(config)
        artifacts = load_artifacts(manifest, catalog, dialect)
    except (ArtifactError, ConfigError) as e:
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
                project_dir or manifest.resolve().parent.parent,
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
    typer.echo(f"Findings: {len(findings)}")
    if findings:
        typer.echo("")
        typer.echo(format_findings(findings))


SNIPPET_WIDTH = 70


def _short(unique_id: str) -> str:
    return unique_id.rsplit(".", 1)[-1]


def format_origins(origins: Sequence[Origin]) -> str:
    """`kind node.column` per origin, e.g. `source orders.amount`; UNION branches joined."""
    return ", ".join(o.describe() for o in origins) or "-"


def format_findings(findings: list[Finding]) -> str:
    """A plain text table, one row per finding column."""
    header = ("CASE", "MODEL", "COLUMN", "ROLE", "READ FROM", "ORIGIN", "SNIPPET", "NOTE")
    rows: list[tuple[str, ...]] = []
    for finding in sorted(findings, key=lambda f: (f.case, f.model, f.snippet)):
        snippet = " ".join(finding.snippet.split())
        if len(snippet) > SNIPPET_WIDTH:
            snippet = snippet[: SNIPPET_WIDTH - 3] + "..."
        for column in finding.columns:
            rows.append(
                (
                    str(finding.case),
                    _short(finding.model),
                    column.column,
                    column.role,
                    _short(column.relation),
                    format_origins(column.origins),
                    snippet,
                    finding.note,
                )
            )
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip()
        for row in [header, *rows]
    ]
    return "\n".join(lines)
