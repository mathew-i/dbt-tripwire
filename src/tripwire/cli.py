"""Command line interface."""

from pathlib import Path
from typing import Annotated

import typer

from tripwire import __version__
from tripwire.artifacts import ArtifactError, load_artifacts
from tripwire.parsing import make_schema, parse_artifacts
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
) -> None:
    """Parse every model and report the silent-killer patterns found in it."""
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

    findings = detect_models(
        result.parsed,
        artifacts.relations,
        make_schema(artifacts.schema, artifacts.dialect),
        artifacts.dialect,
    )
    typer.echo(f"Findings: {len(findings)}")
    if findings:
        typer.echo("")
        typer.echo(format_findings(findings))


SNIPPET_WIDTH = 70


def _short(unique_id: str) -> str:
    return unique_id.rsplit(".", 1)[-1]


def format_findings(findings: list[Finding]) -> str:
    """A plain text table, one row per finding column."""
    header = ("CASE", "MODEL", "COLUMN", "ROLE", "READ FROM", "SNIPPET", "NOTE")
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
