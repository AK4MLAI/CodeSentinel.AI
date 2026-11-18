import os
import subprocess
from pathlib import Path

from codesentinel.core.exceptions import (
    GitCommandError,
    GitCommandTimeoutError,
    GitRepositoryError,
)


class GitClient:
    """Provides safe access to Git commands."""

    def __init__(
        self,
        repository_path: str | Path,
        git_executable: str = "git",
        timeout_seconds: int = 60,
    ) -> None:
        self.repository_path = Path(repository_path).resolve()
        self.git_executable = git_executable
        self.timeout_seconds = timeout_seconds

        self.repository_root = self._validate_repository()

    def _validate_repository(self) -> Path:
        """Validate the Git repository and resolve its root."""

        if not self.repository_path.exists():
            raise GitRepositoryError(f"Repository path does not exist: {self.repository_path}")

        if not self.repository_path.is_dir():
            raise GitRepositoryError(f"Repository path is not a directory: {self.repository_path}")

        try:
            result = self._execute(
                ["rev-parse", "--show-toplevel"],
                timeout=10,
            )
            return Path(result.strip()).resolve()

        except (GitCommandError, GitCommandTimeoutError) as exc:
            raise GitRepositoryError(f"Invalid Git repository: {self.repository_path}") from exc

    def _execute(
        self,
        arguments: list[str],
        timeout: int | None = None,
    ) -> str:
        """Execute a Git command without using a shell."""

        command = [
            self.git_executable,
            "-C",
            str(self.repository_path),
            "--no-pager",
            *arguments,
        ]

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_OPTIONAL_LOCKS"] = "0"

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout or self.timeout_seconds,
                check=False,
                shell=False,
                env=env,
            )

        except subprocess.TimeoutExpired as exc:
            raise GitCommandTimeoutError(f"Git command timed out: {arguments}") from exc

        except FileNotFoundError as exc:
            raise GitRepositoryError(f"Git executable not found: {self.git_executable}") from exc

        if result.returncode != 0:
            raise GitCommandError(
                command=arguments,
                return_code=result.returncode,
                stderr=result.stderr.strip(),
            )

        return result.stdout

    def execute(self, *arguments: str) -> str:
        """Public method for executing Git commands."""

        return self._execute(list(arguments))

    def execute_bytes(
        self,
        *arguments: str,
        timeout: int | None = None,
    ) -> bytes:
        """Execute a Git command and return its raw byte output."""

        command = [
            self.git_executable,
            "-C",
            str(self.repository_path),
            "--no-pager",
            *arguments,
        ]

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_OPTIONAL_LOCKS"] = "0"

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout if timeout is not None else self.timeout_seconds,
                check=False,
                shell=False,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitCommandTimeoutError(f"Git command timed out: {arguments}") from exc
        except FileNotFoundError as exc:
            raise GitRepositoryError(f"Git executable not found: {self.git_executable}") from exc

        if result.returncode != 0:
            raise GitCommandError(
                command=list(arguments),
                return_code=result.returncode,
                stderr=result.stderr.decode("utf-8", errors="replace").strip(),
            )

        return result.stdout

    def get_repository_root(self) -> Path:
        return self.repository_root

    def get_current_branch(self) -> str | None:
        """Return current branch, or None when HEAD is detached."""

        try:
            branch = self.execute(
                "symbolic-ref",
                "--quiet",
                "--short",
                "HEAD",
            )
            return branch.strip()

        except GitCommandError:
            return None

    def get_working_tree_status(self) -> str:
        """Return porcelain working-tree status."""

        return self.execute(
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        )
