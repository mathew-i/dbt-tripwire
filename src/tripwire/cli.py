"""Command line interface. Subcommands are added in later phases."""

import typer

from tripwire import __version__

app = typer.Typer(help="Find SQL patterns in a dbt project that silently return wrong results.")


@app.callback(invoke_without_command=True)
def main(
    version: bool = typer.Option(False, "--version", help="Print the version and exit."),
) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()
