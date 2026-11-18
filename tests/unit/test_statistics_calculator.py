from codesentinel.commit_analyzer.analysis.statistics_calculator import StatisticsCalculator
from codesentinel.commit_analyzer.models.commit_analysis import FileClassification
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


def make_change(
    path: str,
    status: FileChangeStatus,
    *,
    additions: int = 0,
    deletions: int = 0,
    raw_diff_size: int = 0,
    is_binary: bool = False,
    old_mode: str | None = None,
    new_mode: str | None = None,
) -> FileChange:
    return FileChange(
        path=path,
        status=status,
        additions=additions,
        deletions=deletions,
        raw_diff="x" * raw_diff_size,
        is_binary=is_binary,
        old_mode=old_mode,
        new_mode=new_mode,
    )


def test_calculates_change_statistics_and_grouped_metrics():
    changes = [
        make_change("src/new.py", FileChangeStatus.ADDED, additions=5, raw_diff_size=10),
        make_change(
            "tests/test_api.py",
            FileChangeStatus.MODIFIED,
            additions=1,
            deletions=1,
            raw_diff_size=20,
        ),
        make_change("docs/guide.md", FileChangeStatus.DELETED, deletions=3, raw_diff_size=30),
        make_change("assets/logo.png", FileChangeStatus.RENAMED, raw_diff_size=40, is_binary=True),
        make_change("config/app.yaml", FileChangeStatus.COPIED, additions=4, raw_diff_size=50),
        make_change(
            "scripts/deploy.sh",
            FileChangeStatus.TYPE_CHANGED,
            raw_diff_size=60,
            old_mode="100644",
            new_mode="100755",
        ),
        make_change(
            "config-link",
            FileChangeStatus.TYPE_CHANGED,
            raw_diff_size=70,
            old_mode="100644",
            new_mode="120000",
        ),
        make_change(
            "vendor/library",
            FileChangeStatus.MODIFIED,
            raw_diff_size=80,
            old_mode="160000",
            new_mode="160000",
        ),
    ]
    classifications = [
        FileClassification(
            path="src/new.py", language="Python", file_type="source", categories=["source"]
        ),
        FileClassification(
            path="tests/test_api.py",
            language="Python",
            file_type="test",
            categories=["source", "test"],
        ),
        FileClassification(
            path="docs/guide.md",
            language="Markdown",
            file_type="documentation",
            categories=["documentation"],
        ),
        FileClassification(path="assets/logo.png", file_type="binary", categories=["binary"]),
        FileClassification(
            path="config/app.yaml", language="YAML", file_type="config", categories=["config"]
        ),
        FileClassification(
            path="scripts/deploy.sh", language="Shell", file_type="source", categories=["source"]
        ),
        FileClassification(path="config-link", file_type="other"),
        FileClassification(path="vendor/library", file_type="other"),
    ]

    statistics = StatisticsCalculator().calculate(changes, classifications)

    assert statistics.files_changed == 8
    assert statistics.additions == 10
    assert statistics.deletions == 4
    assert statistics.status_counts == {
        FileChangeStatus.ADDED: 1,
        FileChangeStatus.MODIFIED: 2,
        FileChangeStatus.DELETED: 1,
        FileChangeStatus.RENAMED: 1,
        FileChangeStatus.COPIED: 1,
        FileChangeStatus.TYPE_CHANGED: 2,
        FileChangeStatus.UNMERGED: 0,
    }
    assert statistics.binary_files == 1
    assert statistics.submodule_changes == 1
    assert statistics.executable_mode_changes == 1
    assert statistics.symbolic_link_changes == 1
    assert statistics.files_type_changed == 2
    assert statistics.total_diff_size_bytes == 360
    assert statistics.files_by_language["Python"] == 2
    assert statistics.lines_by_language["Python"].model_dump() == {
        "additions": 6,
        "deletions": 1,
        "changed_lines": 7,
    }
    assert statistics.files_by_category["source"] == 3
    assert statistics.lines_by_category["test"].changed_lines == 2
    assert statistics.largest_files[0].path == "src/new.py"
    assert statistics.largest_diffs[0].path == "vendor/library"
