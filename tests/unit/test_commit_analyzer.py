import json
import subprocess

from codesentinel.commit_analyzer.analyzer import CommitAnalyzer
from codesentinel.commit_analyzer.models.commit_analysis import ChangeCategory
from codesentinel.commit_analyzer.models.file_change import FileChangeStatus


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


def test_analyze_latest_uses_head_first_parent(tmp_path):
    create_repository(tmp_path)
    file = tmp_path / "sample.py"
    file.write_text("value = 1\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")
    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    file.write_text("value = 2\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update value")
    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    analysis = CommitAnalyzer(tmp_path).analyze_latest()

    assert analysis.repository_root == str(tmp_path.resolve())
    assert analysis.base_commit is not None
    assert analysis.base_commit.sha == base
    assert analysis.target_commit.sha == target
    assert analysis.is_root_commit is False
    assert len(analysis.changes) == 1
    assert analysis.changes[0].path == "sample.py"
    assert analysis.changes[0].status == FileChangeStatus.MODIFIED
    assert analysis.file_classifications[0].language == "Python"
    assert analysis.file_classifications[0].file_type == "source"
    assert analysis.file_change_classifications[0].classifications[0].category == (
        ChangeCategory.BUSINESS_LOGIC
    )


def test_analyze_root_commit_compares_against_empty_tree(tmp_path):
    create_repository(tmp_path)
    (tmp_path / "first.txt").write_text("initial content\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    analysis = CommitAnalyzer(tmp_path).analyze_commit()

    assert analysis.base_commit is None
    assert analysis.is_root_commit is True
    assert len(analysis.changes) == 1
    assert analysis.changes[0].status == FileChangeStatus.ADDED
    assert analysis.changes[0].additions == 1
    assert analysis.changes[0].new_content == "initial content\n"


def test_analyze_range_returns_requested_commit_metadata(tmp_path):
    create_repository(tmp_path)
    file = tmp_path / "sample.txt"
    file.write_text("one\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "First commit")
    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    file.write_text("two\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Second commit")
    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    analysis = CommitAnalyzer(tmp_path).analyze(base_revision=base, target_revision=target)

    assert analysis.base_commit is not None
    assert analysis.base_commit.sha == base
    assert analysis.target_commit.sha == target
    assert analysis.changes[0].new_content == "two\n"


def test_commit_analysis_serializes_the_versioned_contract(tmp_path):
    create_repository(tmp_path)
    (tmp_path / "sample.txt").write_text("content\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    analysis = CommitAnalyzer(tmp_path).analyze_latest()
    output_path = analysis.write_json(tmp_path / "reports" / "analysis.json")
    payload = json.loads(output_path.read_text(encoding="utf-8"))

    assert analysis.to_json() == output_path.read_text(encoding="utf-8").rstrip("\n")
    assert payload["schema_version"] == "1.0"
    assert payload["repository"]["root"] == str(tmp_path.resolve())
    assert payload["target_commit"]["subject"] == "Initial commit"
    assert payload["base_commit"] is None
    assert payload["changes"][0]["path"] == "sample.txt"
    assert payload["file_classifications"][0]["file_type"] == "other"
    assert payload["file_change_classifications"] == [{"path": "sample.txt", "classifications": []}]
    assert payload["change_classifications"] == []
    assert payload["statistics"]["files_changed"] == 1
    assert payload["statistics"]["additions"] == 1
    assert payload["risk_assessment"]["overall_level"] == "LOW"
    assert payload["risk_assessment"]["indicators"] == []
    assert payload["warnings"] == []
    assert payload["limitations"] == []
