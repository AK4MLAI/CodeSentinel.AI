import subprocess

from codesentinel.commit_analyzer.git.diff_collector import (
    DiffCollector,
)
from codesentinel.commit_analyzer.git.file_change_detector import FileChangeDetector
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.diff_hunk import DiffLineType
from codesentinel.commit_analyzer.models.file_change import FileChangeStatus


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_collect_full_diff_and_line_numbers(tmp_path):

    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    source = tmp_path / "sample.txt"
    source.write_text("line 1\nline 2\nline 3\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    source.write_text("line 1\nnew line\nline 3\nline 4\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update file")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)

    detector = FileChangeDetector(client)

    changes = detector.detect(base, target)

    collector = DiffCollector(client)

    results = collector.collect(base, target, changes)

    change = results[0]

    assert change.old_content == "line 1\nline 2\nline 3\n"
    assert change.new_content == ("line 1\nnew line\nline 3\nline 4\n")

    assert change.additions == 2
    assert change.deletions == 1

    hunk = change.hunks[0]

    added = [line for line in hunk.lines if line.line_type == DiffLineType.ADDED]

    deleted = [line for line in hunk.lines if line.line_type == DiffLineType.DELETED]

    assert added[0].new_line_number == 2
    assert added[0].content == "new line"

    assert deleted[0].old_line_number == 2
    assert deleted[0].content == "line 2"


def test_collect_renamed_file_content(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    old_file = tmp_path / "InvoiceService.java"
    original_content = "class InvoiceService {\n    void process() {}\n}\n"
    old_file.write_text(original_content)

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    new_directory = tmp_path / "invoice"
    new_directory.mkdir()

    new_file = new_directory / "InvoiceService.java"
    old_file.rename(new_file)

    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "Rename invoice service")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)

    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected_changes = collector.collect(base, target, changes)

    assert len(collected_changes) == 1

    change = collected_changes[0]

    assert change.status == FileChangeStatus.RENAMED
    assert change.old_path == "InvoiceService.java"
    assert change.path == "invoice/InvoiceService.java"

    assert change.old_content == original_content
    assert change.new_content == original_content


def test_collect_multiple_diff_hunks(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    source = tmp_path / "MultipleChanges.java"

    original_lines = [f"line {i}" for i in range(1, 21)]
    source.write_text("\n".join(original_lines) + "\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    updated_lines = original_lines.copy()
    updated_lines[1] = "updated line 2"
    updated_lines[18] = "updated line 19"

    source.write_text("\n".join(updated_lines) + "\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update distant lines")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)
    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected_changes = collector.collect(base, target, changes)

    assert len(collected_changes) == 1

    change = collected_changes[0]

    assert len(change.hunks) == 2
    assert change.additions == 2
    assert change.deletions == 2

    added_lines = [
        line for hunk in change.hunks for line in hunk.lines if line.line_type == DiffLineType.ADDED
    ]

    assert len(added_lines) == 2
    assert {line.new_line_number for line in added_lines} == {2, 19}


def test_collect_binary_file(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    source = tmp_path / "document.pdf"

    source.write_bytes(b"%PDF-1.4\x00original binary content")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Add PDF")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    source.write_bytes(b"%PDF-1.4\x00updated binary content")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update PDF")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)
    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected_changes = collector.collect(base, target, changes)

    assert len(collected_changes) == 1

    change = collected_changes[0]

    assert change.path == "document.pdf"
    assert change.is_binary is True
    assert change.hunks == []
    assert change.additions == 0
    assert change.deletions == 0
    assert change.old_content is None
    assert change.new_content is None
    assert change.raw_diff is not None


def test_collect_empty_file_and_missing_trailing_newline(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")

    no_newline_file = tmp_path / "no_newline.txt"
    no_newline_file.write_bytes(b"old content")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    empty_file.write_bytes(b"first line\nsecond line\n")
    no_newline_file.write_bytes(b"new content")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update edge case files")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)
    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected_changes = collector.collect(base, target, changes)

    results = {change.path: change for change in collected_changes}

    # Empty file becomes populated.
    empty_change = results["empty.txt"]

    assert empty_change.old_content == ""
    assert empty_change.new_content == "first line\nsecond line\n"
    assert empty_change.additions == 2
    assert empty_change.deletions == 0

    # File without a trailing newline is modified.
    newline_change = results["no_newline.txt"]

    assert newline_change.old_content == "old content"
    assert newline_change.new_content == "new content"
    assert newline_change.additions == 1
    assert newline_change.deletions == 1

    assert "\\ No newline at end of file" in newline_change.raw_diff


def test_collect_crlf_file(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "core.autocrlf", "false")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    source = tmp_path / "windows_file.txt"

    source.write_bytes(b"line 1\r\nline 2\r\nline 3\r\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    source.write_bytes(b"line 1\r\nupdated line 2\r\nline 3\r\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update CRLF file")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)
    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected = collector.collect(base, target, changes)

    change = collected[0]

    assert change.old_content == "line 1\r\nline 2\r\nline 3\r\n"
    assert change.new_content == "line 1\r\nupdated line 2\r\nline 3\r\n"
    assert change.additions == 1
    assert change.deletions == 1


def test_collect_symbolic_link_content(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    link = tmp_path / "config-link"
    link.write_text("production.yml")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Add regular file")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    target_file = tmp_path / "link-target"
    target_file.write_text("staging.yml")

    blob_hash = git(tmp_path, "hash-object", "-w", "link-target").stdout.strip()

    git(
        tmp_path,
        "update-index",
        "--add",
        "--cacheinfo",
        f"120000,{blob_hash},config-link",
    )

    git(tmp_path, "commit", "-m", "Convert to symbolic link")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    client = GitClient(tmp_path)
    detector = FileChangeDetector(client)
    changes = detector.detect(base, target)

    collector = DiffCollector(client)
    collected = collector.collect(base, target, changes)

    change = collected[0]

    assert change.old_mode == "100644"
    assert change.new_mode == "120000"
    assert change.old_content == "production.yml"
    assert change.new_content == "staging.yml"


def test_collect_submodule_commit_change(tmp_path):
    from codesentinel.commit_analyzer.git.diff_collector import DiffCollector
    from codesentinel.commit_analyzer.git.file_change_detector import (
        FileChangeDetector,
    )
    from codesentinel.commit_analyzer.models.file_change import (
        FileChangeStatus,
    )

    source_repo = tmp_path / "source"
    parent_repo = tmp_path / "parent"
    source_repo.mkdir()
    parent_repo.mkdir()

    # Initialize source repository.
    git(source_repo, "init")
    git(source_repo, "config", "user.name", "Test User")
    git(source_repo, "config", "user.email", "test@example.com")

    source_file = source_repo / "library.txt"
    source_file.write_text("version 1\n")

    git(source_repo, "add", ".")
    git(source_repo, "commit", "-m", "Initial library version")

    first_commit = git(source_repo, "rev-parse", "HEAD").stdout.strip()

    # Initialize parent repository and add submodule.
    git(parent_repo, "init")
    git(parent_repo, "config", "user.name", "Test User")
    git(parent_repo, "config", "user.email", "test@example.com")

    git(
        parent_repo,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        str(source_repo),
        "vendor/shared-library",
    )

    git(parent_repo, "commit", "-m", "Add shared library submodule")

    base_commit = git(parent_repo, "rev-parse", "HEAD").stdout.strip()

    # Create a second commit in the source repository.
    source_file.write_text("version 2\n")

    git(source_repo, "add", ".")
    git(source_repo, "commit", "-m", "Update library")

    second_commit = git(source_repo, "rev-parse", "HEAD").stdout.strip()

    assert first_commit != second_commit

    # Fetch and checkout the updated submodule commit.
    submodule_path = parent_repo / "vendor" / "shared-library"

    git(submodule_path, "fetch", str(source_repo))
    git(submodule_path, "checkout", second_commit)

    # Update the parent repository's submodule reference.
    git(parent_repo, "add", "vendor/shared-library")
    git(parent_repo, "commit", "-m", "Update shared library reference")

    target_commit = git(parent_repo, "rev-parse", "HEAD").stdout.strip()

    # Detect the submodule change.
    git_client = GitClient(parent_repo)

    detector = FileChangeDetector(git_client)
    detected_changes = detector.detect(base_commit, target_commit)

    assert len(detected_changes) == 1

    detected_change = detected_changes[0]

    assert detected_change.path == "vendor/shared-library"
    assert detected_change.status == FileChangeStatus.MODIFIED
    assert detected_change.old_mode == "160000"
    assert detected_change.new_mode == "160000"

    # Collect and enrich the diff.
    collector = DiffCollector(git_client)

    collected_changes = collector.collect(
        base_commit,
        target_commit,
        detected_changes,
    )

    assert len(collected_changes) == 1

    change = collected_changes[0]

    # Verify submodule metadata.
    assert change.is_submodule is True
    assert change.old_submodule_commit == first_commit
    assert change.new_submodule_commit == second_commit

    # Verify ordinary file processing was skipped.
    assert change.old_content is None
    assert change.new_content is None
    assert change.is_binary is False

    assert change.hunks == []
    assert change.additions == 0
    assert change.deletions == 0

    # Raw Git diff should still be retained.
    assert change.raw_diff is not None
    assert change.raw_diff.strip()
