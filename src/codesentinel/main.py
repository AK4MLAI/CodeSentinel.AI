from contextlib import ExitStack
from pathlib import Path
from typing import Annotated

import typer

from codesentinel.commit_analyzer.analyzer import CommitAnalyzer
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
        Path | None, typer.Option("--trace", help="New Ollama trace file (may contain source)."),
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

    from pydantic import ValidationError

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
            trace = None
            if trace_path is not None:
                trace_path.parent.mkdir(parents=True, exist_ok=True)
                trace = stack.enter_context(trace_path.open("x", encoding="utf-8"))
            client = stack.enter_context(httpx.Client(timeout=90.0, trust_env=False))
            result = review_changes(
                analysis, lambda prompt, payload, schema: request_review(
                    client, model, prompt, payload, schema, trace=trace,
                ),
            )
    except FileExistsError:
        typer.echo("Error: The trace path already exists. Choose a new file.", err=True)
        raise typer.Exit(1) from None
    except OSError as exc:
        typer.echo(f"Error: Unable to write review trace: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))
    if result.status in {ReviewStatus.PARTIAL, ReviewStatus.FAILED}:
        raise typer.Exit(1)


def _resolve_output_path(output: str, analysis: CommitAnalysis) -> Path:
    output_path = Path(output)
    is_directory = output.endswith(("/", "\\")) or output_path.is_dir() or not output_path.suffix
    if is_directory:
        return output_path / f"commit-analysis-{analysis.target_commit.short_sha}.json"

    return output_path


if __name__ == "__main__":
    app()
