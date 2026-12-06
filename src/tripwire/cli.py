"""Command line interface."""

from pathlib import Path
from typing import Annotated

import typer

from tripwire import __version__
from tripwire.artifacts import ArtifactError, load_artifacts
from tripwire.parsing import parse_artifacts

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
) -> None:
    """Parse every model and report how many could be analyzed."""
    try:
        artifacts = load_artifacts(manifest, catalog, dialect)
    except ArtifactError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(EXIT_TOOL_ERROR) from e

    result = parse_artifacts(artifacts)
    typer.echo(f"Dialect: {artifacts.dialect}")
    typer.echo(f"Parsed: {len(result.parsed)}")
    typer.echo(f"Not analyzable: {len(result.not_analyzable)}")
    for item in result.not_analyzable:
        typer.echo(f"  {item.node.unique_id}: {item.reason}")
