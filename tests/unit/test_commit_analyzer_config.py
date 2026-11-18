import subprocess

import pytest

from codesentinel.commit_analyzer.analyzer import CommitAnalyzer
from codesentinel.commit_analyzer.config import CommitAnalyzerConfig
from codesentinel.core.exceptions import ConfigurationError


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


def test_loads_default_llm_independent_commit_analyzer_configuration():
    config = CommitAnalyzerConfig.load_default()

    assert config.git.executable == "git"
    assert config.git.timeout_seconds == 60
    assert config.git.diff.rename_threshold == 50
    assert config.git.diff.effective_context_lines == 3
    assert config.git.analysis.merge_strategy.value == "first_parent"
    assert config.analysis.exclusions.is_excluded("node_modules/package/index.js")
    assert config.analysis.exclusions.is_excluded("package-lock.lock")
    assert not hasattr(config, "llm")


def test_rejects_invalid_configuration(tmp_path):
    config_path = tmp_path / "invalid.yaml"
    config_path.write_text("git:\n  diff:\n    rename_threshold: 101\n", encoding="utf-8")

    with pytest.raises(ConfigurationError):
        CommitAnalyzerConfig.load(config_path)


def test_wires_configuration_and_reports_excluded_and_truncated_diffs(tmp_path):
    create_repository(tmp_path)
    source = tmp_path / "app.py"
    lock_file = tmp_path / "dependencies.lock"
    source.write_text("value = 1\n", encoding="utf-8")
    lock_file.write_text("version = 1\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    source.write_text(
        "\n".join(f"value_{index} = {index}" for index in range(30)), encoding="utf-8"
    )
    lock_file.write_text("version = 2\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update application and lock file")

    config_path = tmp_path / "codesentinel.yaml"
    config_path.write_text(
        """
git:
  executable: git
  timeout_seconds: 17
  diff:
    rename_threshold: 75
    include_context: false
    context_lines: 5
    max_diff_size_mb: 0.0001
analysis:
  exclusions:
    directories: []
    files:
      - "*.lock"
""".strip(),
        encoding="utf-8",
    )

    analyzer = CommitAnalyzer(tmp_path, config_path=config_path)
    analysis = analyzer.analyze_latest()

    assert analyzer.git_client.timeout_seconds == 17
    assert analyzer.file_change_detector.rename_threshold == 75
    assert analyzer.diff_collector.context_lines == 0
    assert analyzer.diff_collector.max_diff_size_bytes == 104
    assert [change.path for change in analysis.changes] == ["app.py"]
    assert analysis.changes[0].diff_truncated is True
    assert analysis.changes[0].raw_diff is None
    assert {limitation.code for limitation in analysis.limitations} == {
        "EXCLUDED_PATHS",
        "DIFF_SIZE_LIMIT",
    }
    assert analysis.warnings[0].code == "DIFF_CONTENT_OMITTED"
    assert analysis.warnings[0].affected_paths == ["app.py"]
