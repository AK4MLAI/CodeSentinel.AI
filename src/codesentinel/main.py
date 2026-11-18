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


def _resolve_output_path(output: str, analysis: CommitAnalysis) -> Path:
    output_path = Path(output)
    is_directory = output.endswith(("/", "\\")) or output_path.is_dir() or not output_path.suffix
    if is_directory:
        return output_path / f"commit-analysis-{analysis.target_commit.short_sha}.json"

    return output_path


if __name__ == "__main__":
    app()
