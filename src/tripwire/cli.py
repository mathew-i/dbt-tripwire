"""Command line interface."""

import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Annotated

import typer

from tripwire import __version__
from tripwire.artifacts import ArtifactError, Artifacts, load_artifacts
from tripwire.cardinality import Cardinality
from tripwire.config import (
    DEFAULT_SEMANTICS,
    SEMANTICS,
    ConfigError,
    Semantics,
    TripwireConfig,
    load_config,
    parse_semantics,
    parse_statuses,
)
from tripwire.coverage import Coverage
from tripwire.exceptions import (
    DEFAULT_EXCEPTIONS_FILE,
    ExceptionsError,
    LoadedException,
    Matcher,
    apply_exceptions,
    baseline_entries,
    load_exceptions,
    write_baseline,
)
from tripwire.init import InitError, init_project
from tripwire.lineage import Lineage, Origin
from tripwire.parsing import make_schema, parse_artifacts
from tripwire.profile import Profiler, ProfileUnavailable, open_backend
from tripwire.report import (
    ReportFormat,
    ReportMeta,
    exit_code,
    failing,
    finding_note,
    render,
    short,
    status_counts,
    summary_table,
)
from tripwire.rules import ALL_RULES, Finding, FindingColumn, detect_models
from tripwire.selection import (
    Scope,
    SelectionArgs,
    SelectionError,
    changed_selectors,
    changed_sql_files,
    ephemeral_consumers,
    is_ephemeral,
    make_scope,
    select_models,
    split_selectors,
    stale_files,
)
from tripwire.suggest import Suggester, render_suggestions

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
SemanticsOpt = Annotated[
    str | None,
    typer.Option(
        "--semantics",
        help=f"Whose NULL rules apply where DuckDB and Snowflake differ ({', '.join(SEMANTICS)});"
        f" case 44 reports CONCAT only under snowflake. Default: `semantics` in tripwire.yml,"
        f" else {DEFAULT_SEMANTICS}.",
    ),
]
ConfigOpt = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Path to tripwire.yml. Default: tripwire.yml in the working directory, else in the"
        " project directory, if present.",
    ),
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

SelectOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--select",
        "-s",
        help="Run the rules only on these models, in dbt's selector syntax (fct_orders,"
        " +fct_orders, tag:finance, path:models/marts, state:modified). Resolved with `dbt ls`;"
        " lineage, tests and exceptions still see the whole project. Repeat or space-separate.",
    ),
]
ExcludeOpt = Annotated[
    list[str] | None,
    typer.Option("--exclude", help="Models to leave out, in dbt's selector syntax."),
]
SelectorOpt = Annotated[
    str | None,
    typer.Option("--selector", help="A named selector from the project's selectors.yml."),
]
StateOpt = Annotated[
    Path | None,
    typer.Option(
        "--state",
        help="Directory with the manifest.json that state: selectors compare against"
        " (e.g. the production run's artifacts).",
    ),
]

ChangedOnlyOpt = Annotated[
    bool,
    typer.Option(
        "--changed-only",
        help="Scan only the models whose .sql files are staged in git (for a pre-commit hook);"
        " the same as --select path:<file> for each. Nothing staged: nothing to scan.",
    ),
]

DEFAULT_MANIFEST = Path("target/manifest.json")
DEFAULT_CATALOG = Path("target/catalog.json")


FormatOpt = Annotated[
    str | None,
    typer.Option(
        "--format",
        help="Report format for every --out: csv or json. Default: from each file's extension"
        " (.json is json, anything else csv).",
    ),
]
OutOpt = Annotated[
    list[Path] | None,
    typer.Option(
        "--out",
        help="Write the report to this file; repeat for several files (e.g. .csv and .json).",
    ),
]
FailOnOpt = Annotated[
    str | None,
    typer.Option(
        "--fail-on",
        help="Comma-separated statuses that make the scan exit 1, or `none`. Default:"
        " `fail_on` in tripwire.yml (missing,partially_covered,exception_expired).",
    ),
]

Log = Callable[[str], None]


@dataclass
class ScanResult:
    artifacts: Artifacts
    findings: list[Finding]
    orphaned: list[LoadedException]
    exceptions_path: Path
    settings: TripwireConfig
    runtime: float = 0.0
    counts: dict[str, int] = field(default_factory=dict)
    scope: Scope = field(default_factory=Scope)
    semantics: Semantics = DEFAULT_SEMANTICS
    nothing_to_scan: bool = False
    """A `--select` scan whose selection holds no model of the manifest."""


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(EXIT_TOOL_ERROR)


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
    selection: SelectionArgs | None = None,
    log: Log = typer.echo,
    semantics: str | None = None,
) -> ScanResult:
    """Parse, detect, trace, check coverage and apply exceptions; log the summary lines."""
    started = time.perf_counter()
    project = project_dir or manifest.resolve().parent.parent
    exceptions_path = exceptions or project / DEFAULT_EXCEPTIONS_FILE
    try:
        settings = load_config(config, project)
        chosen = parse_semantics(semantics) if semantics else settings.semantics
        artifacts = load_artifacts(manifest, catalog, dialect or settings.dialect)
        exception_set = load_exceptions(exceptions_path, artifacts.nodes)
    except (ArtifactError, ConfigError, ExceptionsError, ValueError) as e:
        raise _fail(f"--semantics: {e}" if isinstance(e, ValueError) else str(e)) from e
    case_semantics: Semantics = chosen or DEFAULT_SEMANTICS
    for warning in artifacts.warnings:
        log(f"warning: {warning}")

    scope = _scope(selection, artifacts, project, profiles_dir, target, log, manifest)
    if scope.selected is not None and not scope.selected:
        log("Nothing to scan: the selection holds no model")
        return ScanResult(
            artifacts,
            [],
            [],
            exceptions_path,
            settings,
            time.perf_counter() - started,
            {"parsed": 0},
            scope,
            case_semantics,
            nothing_to_scan=True,
        )

    result = parse_artifacts(artifacts)
    log(f"Dialect: {artifacts.dialect}")
    source = "--semantics" if semantics else "tripwire.yml" if chosen else "default"
    log(f"Semantics: {case_semantics} ({source})")
    log(f"Parsed: {len(result.parsed)}")
    log(f"Not analyzable: {len(result.not_analyzable)}")
    for item in result.not_analyzable:
        log(f"  {item.node.unique_id}: {item.reason}")
    if not scope.full:
        selected_not_analyzable = sum(
            1 for item in result.not_analyzable if scope.contains(item.node.unique_id)
        )
        log(f"  {selected_not_analyzable} of them selected")
    selected = [p for p in result.parsed if scope.contains(p.node.unique_id)]
    enabled = set(settings.enabled_cases)
    rules = [r for r in ALL_RULES if r.case in enabled]
    if len(rules) < len(ALL_RULES):
        log(f"Cases: {', '.join(str(r.case) for r in rules) or 'none'} (enabled_cases)")

    profiler: Profiler | None = None
    if no_profile or 2 not in enabled:
        log("Profile: off (--no-profile)" if no_profile else "Profile: off (case 2 disabled)")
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
            log(f"Profile: unavailable ({e}); case 2 uses tests and SQL shape only")
        else:
            profiler = Profiler(backend, artifacts.dialect)
            log(f"Profile: {backend.description}")

    cardinality = Cardinality.from_artifacts(
        artifacts, result.parsed, config=settings, profiler=profiler
    )
    lineage = Lineage.from_artifacts(
        artifacts, result.parsed, not_analyzable=result.not_analyzable, config=settings
    )
    stats: Counter[str] = Counter()
    try:
        findings = detect_models(
            selected,
            artifacts.relations,
            make_schema(artifacts.schema, artifacts.dialect),
            artifacts.dialect,
            semantics=case_semantics,
            rules=rules,
            cardinality=cardinality,
            lineage=lineage,
            stats=stats,
        )
    finally:
        if profiler is not None:
            profiler.close()
    log(
        f"Joins: {stats['one_side']} with a one side ({stats['not_profiled']} not profiled),"
        f" {stats['many_to_many']} many_to_many"
    )
    if profiler is not None:
        log(f"Profile queries: {profiler.queries}")
    log(
        f"Lineage: {lineage.stats['walks']} columns traced,"
        f" {lineage.stats['node_steps']} upstream steps ({lineage.stats['cache_hits']} cached)"
    )

    findings = Coverage(artifacts.tests, settings, artifacts.dialect).apply(findings)
    log(
        f"Tests: {len(artifacts.tests.tests)} generic tests,"
        f" {len(artifacts.tests.constraints)} constraints indexed"
    )

    matcher = Matcher(
        exception_set, artifacts.dialect, names=_names(artifacts), scope=scope.selected
    )
    applied = apply_exceptions(findings, matcher)
    source = str(exceptions_path) if exceptions_path.exists() else "none"
    log(f"Exceptions: {len(exception_set.entries)} (file: {source})")
    for later, earlier in exception_set.duplicates:
        log(f"  warning: duplicate exception {later.describe()}, same as {earlier.source}")
    counts = {
        "parsed": len(result.parsed),
        "selected": len(selected),
        "not_analyzable": len(result.not_analyzable),
        "joins_one_side": stats["one_side"],
        "joins_not_profiled": stats["not_profiled"],
        "joins_many_to_many": stats["many_to_many"],
        "profile_queries": profiler.queries if profiler is not None else 0,
        "lineage_walks": lineage.stats["walks"],
        "generic_tests": len(artifacts.tests.tests),
        "exceptions": len(exception_set.entries),
    }
    return ScanResult(
        artifacts,
        applied.findings,
        applied.orphaned,
        exceptions_path,
        settings,
        time.perf_counter() - started,
        counts,
        scope,
        case_semantics,
    )


def _scope(
    selection: SelectionArgs | None,
    artifacts: Artifacts,
    project: Path,
    profiles_dir: Path | None,
    target: str | None,
    log: Log,
    manifest: Path | None = None,
) -> Scope:
    """Resolve `--select` & co. with `dbt ls`; the whole project when none is given."""
    if selection is None or not selection.active:
        if selection is not None and selection.state is not None:
            log("Scope: all models (--state without --select has no effect)")
        return Scope()
    select = selection.select
    try:
        if selection.changed_only:
            files = changed_sql_files(project)
            log(f"Changed: {len(files)} staged .sql files")
            for file in files:
                log(f"  {file}")
            if manifest is not None:
                for file in stale_files(project, files, manifest):
                    log(
                        f"  warning: {file} changed after {manifest} was written; run"
                        " `dbt compile` so the scan sees the change"
                    )
            if not files:
                return make_scope(selection, set(), artifacts.nodes)
            select = changed_selectors(files)
        ids = select_models(
            project,
            profiles_dir,
            target,
            select=select,
            exclude=selection.exclude,
            selector=selection.selector,
            state=selection.state,
        )
    except SelectionError as e:
        raise _fail(str(e)) from e
    scope = make_scope(selection, ids, artifacts.nodes)
    assert scope.selected is not None
    log(f"Scope: {len(scope.selected)} of {scope.total_models} models ({selection.describe()})")
    if scope.unknown:
        log(
            f"  warning: {len(scope.unknown)} selected models are not in the manifest; it is"
            " older than the project, re-run `dbt compile` (and `dbt docs generate`):"
        )
        for unique_id in scope.unknown:
            log(f"    {unique_id}")
    nodes = artifacts.nodes
    ephemeral = sorted(uid for uid in scope.selected if is_ephemeral(nodes[uid]))
    for unique_id in ephemeral:
        consumers = [nodes[c].name for c in ephemeral_consumers(unique_id, nodes)]
        log(
            f"  {nodes[unique_id].name} is ephemeral and inlined into"
            f" {', '.join(consumers) or 'no model'}; its findings are reported there"
        )
    if ephemeral and len(ephemeral) == len(scope.selected):
        consumers = sorted(
            {nodes[c].name for uid in ephemeral for c in ephemeral_consumers(uid, nodes)}
        )
        hint = " ".join(consumers) if consumers else "the models that use them"
        log(f"  only ephemeral models selected; select instead: --select {hint}")
    return scope


def _names(artifacts: Artifacts) -> dict[str, str]:
    return {uid: node.name for uid, node in artifacts.nodes.items()}


@app.command()
def scan(
    manifest: ManifestOpt = DEFAULT_MANIFEST,
    catalog: CatalogOpt = DEFAULT_CATALOG,
    dialect: DialectOpt = None,
    semantics: SemanticsOpt = None,
    config: ConfigOpt = None,
    exceptions: ExceptionsOpt = None,
    no_profile: NoProfileOpt = False,
    project_dir: ProjectDirOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    target: TargetOpt = None,
    profile_db: ProfileDbOpt = None,
    select: SelectOpt = None,
    exclude: ExcludeOpt = None,
    selector: SelectorOpt = None,
    state: StateOpt = None,
    changed_only: ChangedOnlyOpt = False,
    out: OutOpt = None,
    fmt: FormatOpt = None,
    fail_on: FailOnOpt = None,
) -> None:
    """Parse every model and report the silent-killer patterns found in it.

    Exit code: 0 when no finding has a `--fail-on` status, 1 when one does, 2 on errors.
    With `--select`, the rules run on the selected models only; a selection without models
    prints `Nothing to scan` and exits 0.
    """
    outputs = [(path, _report_format(fmt, path)) for path in out or []]
    fail_statuses = _fail_statuses(fail_on)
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
        _selection(select, exclude, selector, state, changed_only),
        semantics=semantics,
    )
    findings = result.findings
    fail_statuses = fail_statuses if fail_statuses is not None else result.settings.fail_on
    statuses = status_counts(findings, result.orphaned)
    failed = failing(findings, result.orphaned, fail_statuses)
    scope = result.scope
    scoped = "" if scope.full else f" in {len(scope.selected or ())} selected models"
    typer.echo(f"Findings: {len(findings)}{scoped}")
    typer.echo(
        f"Status: {len(failed)} failing ({statuses['missing']} missing,"
        f" {statuses['partially_covered']} partially_covered,"
        f" {statuses['exception_expired']} exception_expired),"
        f" {statuses['weakly_covered']} weakly_covered, {statuses['covered']} covered,"
        f" {statuses['exception']} exception, {len(result.orphaned)} exception_orphaned"
    )
    if findings:
        typer.echo("")
        typer.echo(format_findings(findings))
        typer.echo("")
        typer.echo(summary_table(findings))
    if result.orphaned:
        typer.echo("")
        typer.echo("Orphaned exceptions (match no finding; remove them):")
        for loaded in result.orphaned:
            typer.echo(f"  exception_orphaned  {loaded.describe()}")
    if outputs:
        meta = ReportMeta(
            tripwire_version=__version__,
            dialect=result.artifacts.dialect,
            semantics=result.semantics,
            dbt_version=result.artifacts.dbt_version,
            fail_on=fail_statuses,
            runtime_seconds=round(result.runtime, 3),
            counts=result.counts,
            selection=scope.to_json(),
        )
        for path, report_format in outputs:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(render(report_format, findings, result.orphaned, meta))
            except OSError as e:
                raise _fail(f"cannot write {path}: {e}") from e
            typer.echo(f"Report: {path} ({report_format})")
    typer.echo(f"Runtime: {result.runtime:.2f}s")
    code = exit_code(findings, result.orphaned, fail_statuses)
    on = ",".join(fail_statuses) or "none"
    where = "" if scope.full else f"; {scope.args.describe()}"
    typer.echo(f"Result: {'FAIL' if code else 'PASS'} (--fail-on {on}{where})")
    raise typer.Exit(code)


def _selection(
    select: list[str] | None,
    exclude: list[str] | None,
    selector: str | None,
    state: Path | None,
    changed_only: bool = False,
) -> SelectionArgs:
    if changed_only and (select or selector):
        raise _fail("--changed-only selects the staged .sql files; drop --select / --selector")
    return SelectionArgs(
        split_selectors(select), split_selectors(exclude), selector, state, changed_only
    )


def _report_format(fmt: str | None, out: Path) -> ReportFormat:
    value = fmt.lower() if fmt else ""
    if not value:
        return "json" if out.suffix.lower() == ".json" else "csv"
    if value == "json":
        return "json"
    if value != "csv":
        raise _fail(f"--format must be csv or json, not {fmt!r}")
    return "csv"


def _fail_statuses(value: str | None) -> list[str] | None:
    if value is None:
        return None
    try:
        return parse_statuses(value)
    except ValueError as e:
        raise _fail(f"--fail-on: {e}") from e


@app.command()
def baseline(
    manifest: ManifestOpt = DEFAULT_MANIFEST,
    catalog: CatalogOpt = DEFAULT_CATALOG,
    dialect: DialectOpt = None,
    semantics: SemanticsOpt = None,
    config: ConfigOpt = None,
    exceptions: ExceptionsOpt = None,
    no_profile: NoProfileOpt = False,
    project_dir: ProjectDirOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    target: TargetOpt = None,
    profile_db: ProfileDbOpt = None,
    select: SelectOpt = None,
    exclude: ExcludeOpt = None,
    selector: SelectorOpt = None,
    state: StateOpt = None,
) -> None:
    """Accept every current failing finding (`missing`, `partially_covered`): add it to the
    exceptions file with its fingerprint.

    Existing entries are kept. Findings with an expired exception are not renewed. With
    `--select`, only findings in the selected models are added.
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
        _selection(select, exclude, selector, state),
        semantics=semantics,
    )
    if result.nothing_to_scan:
        typer.echo(f"Baseline: nothing added to {result.exceptions_path}")
        return
    entries = baseline_entries(result.findings, _names(result.artifacts), date.today())
    write_baseline(result.exceptions_path, entries)
    expired = sum(1 for f in result.findings if f.status == "exception_expired")
    typer.echo(f"Baseline: {len(entries)} exceptions added to {result.exceptions_path}")
    if expired:
        typer.echo(f"  {expired} findings with an expired exception were not renewed")


@app.command()
def suggest(
    manifest: ManifestOpt = DEFAULT_MANIFEST,
    catalog: CatalogOpt = DEFAULT_CATALOG,
    dialect: DialectOpt = None,
    semantics: SemanticsOpt = None,
    config: ConfigOpt = None,
    exceptions: ExceptionsOpt = None,
    no_profile: NoProfileOpt = False,
    project_dir: ProjectDirOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    target: TargetOpt = None,
    profile_db: ProfileDbOpt = None,
    select: SelectOpt = None,
    exclude: ExcludeOpt = None,
    selector: SelectorOpt = None,
    state: StateOpt = None,
) -> None:
    """Print yml snippets with the tests that would cover the failing findings.

    One test per path without one, at the path's origin, grouped by the yml file that declares
    the node. Findings no test can cover get an exception entry to fill in. With `--select`,
    only findings in the selected models count. The scan summary
    goes to stderr, so stdout holds only the snippets.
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
        _selection(select, exclude, selector, state),
        log=lambda line: typer.echo(line, err=True),
        semantics=semantics,
    )
    nodes = result.artifacts.nodes
    suggestions = Suggester(nodes, result.settings).build(result.findings)
    typer.echo(
        render_suggestions(
            suggestions,
            nodes,
            dialect=result.artifacts.dialect,
            dbt_version=result.artifacts.dbt_version,
            all_findings=result.findings,
            exceptions_file=result.exceptions_path.name,
        ),
        nl=False,
    )
    typer.echo(
        f"Suggest: {len(suggestions.tests)} tests, {len(suggestions.untestable)} findings"
        " no test can cover",
        err=True,
    )


@app.command()
def init(
    project_dir: Annotated[
        Path, typer.Option("--project-dir", help="dbt project root (with dbt_project.yml).")
    ] = Path("."),
    manifest: Annotated[
        Path | None,
        typer.Option(
            "--manifest", help="manifest.json to detect the adapter from. Default: target-path."
        ),
    ] = None,
    dialect: DialectOpt = None,
    semantics: SemanticsOpt = None,
    profiles_dir: ProfilesDirOpt = None,
    ci: Annotated[
        str | None,
        typer.Option(
            "--ci",
            help="Also write a CI workflow: `github` writes .github/workflows/tripwire.yml in"
            " the repository root, for the detected project kind.",
        ),
    ] = None,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Overwrite tripwire.yml (and the workflow). The exceptions file is never"
            " replaced.",
        ),
    ] = False,
) -> None:
    """Set up tripwire in a dbt project: write tripwire.yml with the detected dialect and
    semantics, and an empty tripwire_exceptions.yml.

    Reads dbt_project.yml, the latest manifest.json (run `dbt compile` first) and the
    project's dbt profile. No other file of the project changes.
    """
    if ci is not None and ci != "github":
        raise _fail(f"--ci must be github, not {ci!r}")
    try:
        chosen = parse_semantics(semantics) if semantics else None
        result = init_project(
            project_dir,
            manifest=manifest,
            dialect=dialect,
            semantics=chosen,
            profiles_dir=profiles_dir,
            ci="github" if ci else None,
            force=force,
        )
    except (InitError, ValueError) as e:
        raise _fail(str(e)) from e
    detection = result.detection
    typer.echo(f"Project: {detection.kind}")
    typer.echo(f"Dialect: {detection.dialect}")
    typer.echo(f"Semantics: {detection.semantics}")
    for path in result.written:
        typer.echo(f"Wrote: {path}")
    for path in result.kept:
        typer.echo(f"Kept: {path} (exists; --force overwrites tripwire.yml)")
    for note in result.notes:
        typer.echo(f"note: {note}")
    typer.echo("")
    typer.echo("Next:")
    typer.echo("  dbt run --empty        # or dbt build: tables for catalog.json (and data)")
    typer.echo("  dbt docs generate      # catalog.json")
    typer.echo("  dbt compile            # manifest.json with the compiled SQL")
    typer.echo("  tripwire scan")
    typer.echo("  tripwire baseline      # optional: accept today's findings, fail only on new")


SNIPPET_WIDTH = 70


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
        note = finding_note(finding)
        for column in finding.columns:
            rows.append(
                (
                    str(finding.case),
                    short(finding.model),
                    column.column,
                    column.role,
                    short(column.relation),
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
