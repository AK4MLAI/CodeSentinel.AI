import subprocess

from codesentinel.commit_analyzer.git.file_change_detector import (
    FileChangeDetector,
)
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.file_change import (
    FileChangeStatus,
)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_detect_added_modified_and_deleted_files(tmp_path):

    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    (tmp_path / "existing.txt").write_text("old")
    (tmp_path / "deleted.txt").write_text("remove")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    (tmp_path / "existing.txt").write_text("updated")
    (tmp_path / "added.txt").write_text("new")
    (tmp_path / "deleted.txt").unlink()

    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "Update files")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    detector = FileChangeDetector(GitClient(tmp_path))

    changes = detector.detect(base, target)

    statuses = {change.path: change.status for change in changes}

    assert statuses["existing.txt"] == FileChangeStatus.MODIFIED
    assert statuses["added.txt"] == FileChangeStatus.ADDED
    assert statuses["deleted.txt"] == FileChangeStatus.DELETED


def test_detect_renamed_file(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    old_file = tmp_path / "InvoiceService.java"
    old_file.write_text("class InvoiceService {\n    void process() {}\n}\n")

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

    detector = FileChangeDetector(GitClient(tmp_path))
    changes = detector.detect(base, target)

    assert len(changes) == 1

    change = changes[0]

    assert change.status == FileChangeStatus.RENAMED
    assert change.old_path == "InvoiceService.java"
    assert change.path == "invoice/InvoiceService.java"
    assert change.similarity is not None
    assert change.similarity >= 50


def test_detect_copied_file_includes_raw_mode_metadata(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    source = tmp_path / "source.txt"
    source.write_text("shared content\n" * 20)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Add source")
    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    source.write_text("updated shared content\n" + "shared content\n" * 19)
    copied = tmp_path / "copied.txt"
    copied.write_text("shared content\n" * 20)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Copy source")
    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    changes = FileChangeDetector(GitClient(tmp_path)).detect(base, target)
    copied_change = next(change for change in changes if change.path == "copied.txt")

    assert copied_change.status == FileChangeStatus.COPIED
    assert copied_change.old_path == "source.txt"
    assert copied_change.old_mode == "100644"
    assert copied_change.new_mode == "100644"


def test_detect_files_with_spaces_and_unicode(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    file_paths = [
        "Invoice Service.java",
        "src/Überprüfung.java",
    ]

    for file_path in file_paths:
        file = tmp_path / file_path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("class Test {}\n", encoding="utf-8")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    (tmp_path / file_paths[0]).write_text(
        "class InvoiceService { void process() {} }\n",
        encoding="utf-8",
    )

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update files")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    detector = FileChangeDetector(GitClient(tmp_path))
    changes = detector.detect(base, target)

    assert len(changes) == 1
    assert changes[0].path == "Invoice Service.java"


def test_detect_executable_mode_change(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")
    git(tmp_path, "config", "core.filemode", "false")

    script = tmp_path / "deploy.sh"
    script.write_text("#!/bin/sh\necho deploy\n")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Add deployment script")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    # Set executable bit directly in Git's index.
    git(tmp_path, "update-index", "--chmod=+x", "deploy.sh")

    git(tmp_path, "commit", "-m", "Make script executable")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    detector = FileChangeDetector(GitClient(tmp_path))
    changes = detector.detect(base, target)

    assert len(changes) == 1

    change = changes[0]

    assert change.path == "deploy.sh"
    assert change.status == FileChangeStatus.MODIFIED


def test_detect_symbolic_link_mode_change(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    link = tmp_path / "config-link"
    link.write_text("production.yml")

    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Add regular file")

    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    # Create a blob containing the symbolic link target.
    target_file = tmp_path / "link-target"
    target_file.write_text("production.yml")

    blob_hash = git(tmp_path, "hash-object", "-w", "link-target").stdout.strip()

    # Replace the regular file in Git's index with a symbolic link.
    git(
        tmp_path,
        "update-index",
        "--add",
        "--cacheinfo",
        f"120000,{blob_hash},config-link",
    )

    git(tmp_path, "commit", "-m", "Convert file to symbolic link")

    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    detector = FileChangeDetector(GitClient(tmp_path))

    changes = detector.detect(base, target)

    assert len(changes) == 1

    change = changes[0]

    assert change.path == "config-link"
    assert change.status == FileChangeStatus.TYPE_CHANGED
    assert change.old_mode == "100644"
    assert change.new_mode == "120000"


def test_detect_submodule_commit_change(tmp_path):
    source_repo = tmp_path / "source"
    parent_repo = tmp_path / "parent"

    source_repo.mkdir()
    parent_repo.mkdir()

    # Initialize the source repository.
    git(source_repo, "init")
    git(source_repo, "config", "user.name", "Test User")
    git(source_repo, "config", "user.email", "test@example.com")

    source_file = source_repo / "library.txt"
    source_file.write_text("version 1\n")

    git(source_repo, "add", ".")
    git(source_repo, "commit", "-m", "Initial library version")

    first_commit = git(source_repo, "rev-parse", "HEAD").stdout.strip()

    # Initialize the parent repository.
    git(parent_repo, "init")
    git(parent_repo, "config", "user.name", "Test User")
    git(parent_repo, "config", "user.email", "test@example.com")

    # Add the source repository as a submodule.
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

    base = git(parent_repo, "rev-parse", "HEAD").stdout.strip()

    # Create a new commit in the source repository.
    source_file.write_text("version 2\n")

    git(source_repo, "add", ".")
    git(source_repo, "commit", "-m", "Update library")

    second_commit = git(source_repo, "rev-parse", "HEAD").stdout.strip()

    assert first_commit != second_commit

    # Update the submodule reference in the parent repository.
    submodule_path = parent_repo / "vendor" / "shared-library"

    git(
        submodule_path,
        "fetch",
        str(source_repo),
    )

    git(submodule_path, "checkout", second_commit)

    git(parent_repo, "add", "vendor/shared-library")
    git(parent_repo, "commit", "-m", "Update shared library reference")

    target = git(parent_repo, "rev-parse", "HEAD").stdout.strip()

    detector = FileChangeDetector(GitClient(parent_repo))
    changes = detector.detect(base, target)

    assert len(changes) == 1

    change = changes[0]

    assert change.path == "vendor/shared-library"
    assert change.status == FileChangeStatus.MODIFIED
    assert change.old_mode == "160000"
    assert change.new_mode == "160000"
