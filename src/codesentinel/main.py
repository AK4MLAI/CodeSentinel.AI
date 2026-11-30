from contextlib import ExitStack
from functools import partial
from pathlib import Path
from typing import Annotated, Literal, TextIO

import typer
from pydantic import ValidationError

from codesentinel.commit_analyzer.analyzer import CommitAnalyzer
from codesentinel.commit_analyzer.config import CommitAnalyzerConfig
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis
from codesentinel.core.exceptions import CodeSentinelError

app = typer.Typer(
    name="codesentinel",
    help="Analyze Git commits with CodeSentinel.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """CodeSentinel command-line interface."""


@app.command()
def analyze(
    revision: Annotated[
        str,
        typer.Argument(help="Commit revision or an explicit BASE..TARGET range."),
    ] = "HEAD",
    repository: Annotated[
        Path,
        typer.Option("--repo", "-r", help="Path to the Git repository to analyze."),
    ] = Path("."),
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Path to a CodeSentinel YAML configuration file."),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="JSON file path, or a directory such as reports/ for an auto-named report.",
        ),
    ] = None,
) -> None:
    """Analyze HEAD, one commit, or an explicit Git commit range."""

    try:
        analyzer = CommitAnalyzer(repository, config_path=config_path)
        analysis = _analyze_revision(analyzer, revision)
    except (CodeSentinelError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if output is None:
        typer.echo(analysis.to_json())
        return

    output_path = _resolve_output_path(output, analysis)
    analysis.write_json(output_path)
    typer.echo(f"Wrote JSON report: {output_path}")


def _analyze_revision(analyzer: CommitAnalyzer, revision: str) -> CommitAnalysis:
    if ".." not in revision:
        return analyzer.analyze_commit(revision)

    base_revision, separator, target_revision = revision.partition("..")
    if not separator or not base_revision or not target_revision or target_revision.startswith("."):
        raise ValueError("Commit ranges must use the form BASE..TARGET.")

    return analyzer.analyze_range(base_revision, target_revision)


@app.command("review")
def review_commit(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review the supplied commit diff for correctness and print JSON."""
    try:
        import httpx
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        typer.echo("Error: Install review support with pip install -e '.[llm]'.", err=True)
        raise typer.Exit(1) from None

    from codesentinel.correctness_review import ReviewStatus, review_changes
    from codesentinel.llm.providers.ollama import request_review

    try:
        analysis = CommitAnalysis.model_validate_json(report.read_bytes())
    except (OSError, ValidationError):
        typer.echo("Error: Expected a readable Commit Analyzer JSON report.", err=True)
        raise typer.Exit(1) from None

    if not model.strip() or model.endswith("-cloud") or ":cloud" in model:
        typer.echo("Error: Select a locally installed, non-cloud Ollama model.", err=True)
        raise typer.Exit(1)

    try:
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review_changes(
                analysis,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                    trace=trace,
                ),
            )
    except OSError as exc:
        typer.echo(f"Error: Unable to write review trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {ReviewStatus.PARTIAL, ReviewStatus.FAILED}:
        raise typer.Exit(1)


@app.command("context")
def resolve_commit_context(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    repository: Annotated[
        Path | None,
        typer.Option("--repo", "-r", help="Override the report's repository path."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Use the same exclusions as analyze."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Resolve change dependencies and recommend specialist reviews as JSON."""
    try:
        import httpx

        from codesentinel.context_resolver.resolver import resolve_context
        from codesentinel.llm.providers.ollama import request_review
    except ModuleNotFoundError as exc:
        if exc.name not in {"httpx", "tree_sitter", "tree_sitter_java"}:
            raise
        typer.echo("Error: Install CACRA support with pip install -e '.[llm,cacra]'.", err=True)
        raise typer.Exit(1) from None

    try:
        analysis = CommitAnalysis.model_validate_json(report.read_bytes())
    except (OSError, ValidationError):
        typer.echo("Error: Expected a readable Commit Analyzer JSON report.", err=True)
        raise typer.Exit(1) from None

    model = _local_model(model)

    try:
        config = (
            CommitAnalyzerConfig.load(config_path)
            if config_path
            else CommitAnalyzerConfig.load_default()
        )
        git = GitClient(
            repository or analysis.repository_root,
            git_executable=config.git.executable,
            timeout_seconds=config.git.timeout_seconds,
        )
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = resolve_context(
                analysis,
                git,
                config.analysis.exclusions,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                    trace=trace,
                ),
            )
    except CodeSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None
    except OSError as exc:
        if trace_path is None:
            raise
        typer.echo(f"Error: Unable to write CACRA trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {"partial", "failed"}:
        raise typer.Exit(1)


@app.command("architecture")
def review_commit_architecture(
    report: Annotated[Path, typer.Argument(help="Existing CACRA context JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review architecture regressions using the supplied CACRA evidence."""
    try:
        import httpx
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        typer.echo("Error: Install review support with pip install -e '.[llm]'.", err=True)
        raise typer.Exit(1) from None

    from codesentinel.architecture_review import review_architecture
    from codesentinel.context_resolver.models import ContextReport
    from codesentinel.llm.providers.ollama import request_review

    try:
        context = ContextReport.model_validate_json(report.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValidationError):
        typer.echo("Error: Expected a readable CACRA context JSON report.", err=True)
        raise typer.Exit(1) from None

    model = _local_model(model)
    try:
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review_architecture(
                context,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                    trace=trace,
                ),
            )
    except OSError as exc:
        if trace_path is None:
            raise
        typer.echo(f"Error: Unable to write architecture trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {"partial", "failed"}:
        raise typer.Exit(1)


@app.command("database")
def review_commit_database(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed SQL, migrations, and persistence code for database regressions."""
    try:
        import httpx
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        typer.echo("Error: Install review support with pip install -e '.[llm]'.", err=True)
        raise typer.Exit(1) from None

    from codesentinel.context_resolver.models import ContextReport
    from codesentinel.database_review import review_database
    from codesentinel.llm.providers.ollama import request_review

    try:
        analysis = CommitAnalysis.model_validate_json(report.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValidationError):
        typer.echo("Error: Expected a readable Commit Analyzer JSON report.", err=True)
        raise typer.Exit(1) from None

    context = None
    if context_path is not None:
        try:
            context = ContextReport.model_validate_json(
                context_path.read_text(encoding="utf-8-sig"),
            )
        except (OSError, UnicodeError, ValidationError):
            typer.echo("Error: Expected a readable CACRA context JSON report.", err=True)
            raise typer.Exit(1) from None

    model = _local_model(model)
    try:
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review_database(
                analysis,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                    trace=trace,
                ),
                context=context,
            )
    except CodeSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None
    except OSError as exc:
        if trace_path is None:
            raise
        typer.echo(f"Error: Unable to write database trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {"partial", "failed"}:
        raise typer.Exit(1)


@app.command("security")
def review_commit_security(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    advisories_path: Annotated[
        Path | None,
        typer.Option("--advisories", help="Trusted local advisory snapshot JSON."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New metadata-only trace file (no source)."),
    ] = None,
) -> None:
    """Review security controls and check changed dependency versions offline."""
    try:
        import httpx
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        typer.echo("Error: Install review support with pip install -e '.[llm]'.", err=True)
        raise typer.Exit(1) from None

    from codesentinel.llm.providers.ollama import request_review
    from codesentinel.security_dependencies import AdvisorySnapshot
    from codesentinel.security_review import review_security

    try:
        analysis = CommitAnalysis.model_validate_json(report.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValidationError):
        typer.echo("Error: Expected a readable Commit Analyzer JSON report.", err=True)
        raise typer.Exit(1) from None

    snapshot = None
    if advisories_path is not None:
        try:
            snapshot = AdvisorySnapshot.model_validate_json(
                advisories_path.read_text(encoding="utf-8-sig"),
            )
        except (OSError, UnicodeError, ValidationError):
            typer.echo("Error: Expected a readable local advisory snapshot JSON.", err=True)
            raise typer.Exit(1) from None

    model = _local_model(model)
    try:
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review_security(
                analysis,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                ),
                advisories=snapshot,
                trace=trace,
            )
    except OSError as exc:
        if trace_path is None:
            raise
        typer.echo(f"Error: Unable to write security trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2, exclude_none=True))
    if result.status in {"partial", "failed"}:
        raise typer.Exit(1)


@app.command("performance")
def review_commit_performance(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed code and configuration for performance regressions."""
    _review_anchored_command(report, model, context_path, trace_path, "performance")


@app.command("concurrency")
def review_commit_concurrency(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed code and configuration for concurrency regressions."""
    _review_anchored_command(report, model, context_path, trace_path, "concurrency")


@app.command("error-handling")
def review_commit_error_handling(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed failure paths and error-handling contracts."""
    _review_anchored_command(report, model, context_path, trace_path, "error-handling")


@app.command("standards")
def review_commit_standards(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    guidelines_path: Annotated[
        Path | None,
        typer.Option("--guidelines", help="Project coding rules in JSON."),
    ] = None,
    checks_path: Annotated[
        Path | None,
        typer.Option("--checks", help="Existing normalized tool diagnostics JSON."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed code against evidenced project standards."""
    _review_anchored_command(
        report,
        model,
        context_path,
        trace_path,
        "standards",
        guidelines_path=guidelines_path,
        checks_path=checks_path,
    )


@app.command("maintainability")
def review_commit_maintainability(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed code for concrete maintenance costs."""
    _review_anchored_command(report, model, context_path, trace_path, "maintainability")


@app.command("testing")
def review_commit_testing(
    report: Annotated[Path, typer.Argument(help="Existing Commit Analyzer JSON report.")],
    model: Annotated[str, typer.Option("--model", help="Locally installed Ollama model.")],
    context_path: Annotated[
        Path | None,
        typer.Option("--context", help="Optional CACRA report for the same comparison."),
    ] = None,
    trace_path: Annotated[
        Path | None,
        typer.Option("--trace", help="New Ollama trace file (may contain source)."),
    ] = None,
) -> None:
    """Review changed behavior and test evidence for coverage and assertion gaps."""
    _review_anchored_command(report, model, context_path, trace_path, "testing")


def _review_anchored_command(
    report: Path,
    model: str,
    context_path: Path | None,
    trace_path: Path | None,
    specialist: Literal[
        "performance", "concurrency", "error-handling", "standards", "maintainability", "testing"
    ],
    *,
    guidelines_path: Path | None = None,
    checks_path: Path | None = None,
) -> None:
    try:
        import httpx
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        typer.echo("Error: Install review support with pip install -e '.[llm]'.", err=True)
        raise typer.Exit(1) from None

    from codesentinel.concurrency_review import review_concurrency
    from codesentinel.context_resolver.models import ContextReport
    from codesentinel.error_handling_review import review_error_handling
    from codesentinel.llm.providers.ollama import request_review
    from codesentinel.maintainability_review import review_maintainability
    from codesentinel.performance_review import review_performance
    from codesentinel.standards_review import AutomatedChecks, ProjectGuidelines, review_standards
    from codesentinel.testing_review import review_testing

    try:
        analysis = CommitAnalysis.model_validate_json(report.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValidationError):
        typer.echo("Error: Expected a readable Commit Analyzer JSON report.", err=True)
        raise typer.Exit(1) from None

    context = None
    if context_path is not None:
        try:
            context = ContextReport.model_validate_json(
                context_path.read_text(encoding="utf-8-sig"),
            )
        except (OSError, UnicodeError, ValidationError):
            typer.echo("Error: Expected a readable CACRA context JSON report.", err=True)
            raise typer.Exit(1) from None

    model = _local_model(model)
    guidelines = None
    if guidelines_path is not None:
        try:
            guidelines = ProjectGuidelines.model_validate_json(
                guidelines_path.read_text(encoding="utf-8-sig"),
            )
        except (OSError, UnicodeError, ValidationError):
            typer.echo("Error: Expected readable project guidelines JSON.", err=True)
            raise typer.Exit(1) from None
    checks = None
    if checks_path is not None:
        try:
            checks = AutomatedChecks.model_validate_json(
                checks_path.read_text(encoding="utf-8-sig"),
            )
        except (OSError, UnicodeError, ValidationError):
            typer.echo("Error: Expected readable automated diagnostics JSON.", err=True)
            raise typer.Exit(1) from None
    review = {
        "concurrency": review_concurrency,
        "error-handling": review_error_handling,
        "maintainability": review_maintainability,
        "performance": review_performance,
        "standards": partial(review_standards, guidelines=guidelines, checks=checks),
        "testing": review_testing,
    }[specialist]
    try:
        with ExitStack() as stack:
            trace = _open_trace(stack, trace_path)
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review(
                analysis,
                lambda prompt, payload, schema: request_review(
                    client,
                    model,
                    prompt,
                    payload,
                    schema,
                    trace=trace,
                ),
                context=context,
            )
    except CodeSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None
    except OSError as exc:
        if trace_path is None:
            raise
        typer.echo(f"Error: Unable to write {specialist} trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {"partial", "failed"}:
        raise typer.Exit(1)


def _local_model(model: str) -> str:
    model = model.strip()
    if not model or model.lower().endswith("-cloud") or ":cloud" in model.lower():
        typer.echo("Error: Select a locally installed, non-cloud Ollama model.", err=True)
        raise typer.Exit(1)
    return model


def _open_trace(stack: ExitStack, path: Path | None) -> TextIO | None:
    if path is None:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        return stack.enter_context(path.open("x", encoding="utf-8"))
    except FileExistsError:
        typer.echo("Error: The trace path already exists. Choose a new file.", err=True)
        raise typer.Exit(1) from None


def _resolve_output_path(output: str, analysis: CommitAnalysis) -> Path:
    output_path = Path(output)
    is_directory = output.endswith(("/", "\\")) or output_path.is_dir() or not output_path.suffix
    if is_directory:
        return output_path / f"commit-analysis-{analysis.target_commit.short_sha}.json"

    return output_path


if __name__ == "__main__":
    app()
