import json
import subprocess

from typer.testing import CliRunner

from codesentinel.main import app


def git(repository, *args):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def create_repository(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    file = tmp_path / "sample.py"
    file.write_text("value = 1\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")
    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    file.write_text("value = 2\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update value")
    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()
    return base, target


def test_analyze_command_writes_json_to_stdout_for_head_and_range(tmp_path):
    base, target = create_repository(tmp_path)
    runner = CliRunner()

    head_result = runner.invoke(app, ["analyze", "--repo", str(tmp_path)])
    range_result = runner.invoke(app, ["analyze", f"{base}..{target}", "--repo", str(tmp_path)])

    assert head_result.exit_code == 0
    assert json.loads(head_result.output)["target_commit"]["sha"] == target
    assert range_result.exit_code == 0
    assert json.loads(range_result.output)["comparison_strategy"] == "EXPLICIT_RANGE"


def test_analyze_command_writes_auto_named_report_to_directory(tmp_path):
    _, target = create_repository(tmp_path)
    reports_directory = tmp_path / "reports"
    runner = CliRunner()

    result = runner.invoke(
        app,
        ["analyze", "HEAD", "--repo", str(tmp_path), "--output", f"{reports_directory}/"],
    )

    report_path = reports_directory / f"commit-analysis-{target[:7]}.json"
    assert result.exit_code == 0
    assert report_path.exists()
    assert json.loads(report_path.read_text(encoding="utf-8"))["target_commit"]["sha"] == target
