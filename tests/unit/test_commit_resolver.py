import subprocess

import pytest

from codesentinel.commit_analyzer.git.commit_resolver import CommitResolver
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.core.exceptions import (
    CommitResolutionError,
    InvalidCommitRangeError,
)


def run_git(repository, *args):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.fixture
def git_repository(tmp_path):
    run_git(tmp_path, "init")
    run_git(tmp_path, "config", "user.name", "Test User")
    run_git(tmp_path, "config", "user.email", "test@example.com")

    file = tmp_path / "sample.txt"
    file.write_text("Initial content")

    run_git(tmp_path, "add", ".")
    run_git(tmp_path, "commit", "-m", "Initial commit")

    first_commit = run_git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    file.write_text("Updated content")

    run_git(tmp_path, "add", ".")
    run_git(tmp_path, "commit", "-m", "Update sample file")

    second_commit = run_git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    return tmp_path, first_commit, second_commit


def test_resolve_commit(git_repository):
    repository, _, second = git_repository

    resolver = CommitResolver(GitClient(repository))
    commit = resolver.resolve_commit(second)

    assert commit.sha == second
    assert commit.short_sha == second[:7]
    assert commit.subject == "Update sample file"
    assert len(commit.parent_shas) == 1
    assert commit.is_merge_commit is False


def test_resolve_commit_range(git_repository):
    repository, first, second = git_repository

    resolver = CommitResolver(GitClient(repository))

    result = resolver.resolve_range(first, second)

    assert result.base_commit.sha == first
    assert result.target_commit.sha == second


def test_reject_invalid_commit(git_repository):
    repository, _, _ = git_repository

    resolver = CommitResolver(GitClient(repository))

    with pytest.raises(CommitResolutionError):
        resolver.resolve_commit("invalid-commit-reference")


def test_reject_identical_commits(git_repository):
    repository, first, _ = git_repository

    resolver = CommitResolver(GitClient(repository))

    with pytest.raises(InvalidCommitRangeError):
        resolver.resolve_range(first, first)
