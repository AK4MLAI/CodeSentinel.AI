import subprocess

import pytest

from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.core.exceptions import GitRepositoryError


def test_git_client_rejects_invalid_repository(tmp_path):
    with pytest.raises(GitRepositoryError):
        GitClient(tmp_path / "invalid")


def test_git_client_resolves_repository_root(tmp_path):
    subprocess.run(
        ["git", "init", str(tmp_path)],
        check=True,
        capture_output=True,
    )

    client = GitClient(tmp_path)

    assert client.get_repository_root() == tmp_path.resolve()
