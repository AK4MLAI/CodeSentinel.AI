class CodeSentinelError(Exception):
    """Base exception for CodeSentinel."""


class ConfigurationError(CodeSentinelError):
    """Raised when CodeSentinel configuration cannot be loaded or validated."""


class GitError(CodeSentinelError):
    """Base exception for Git-related failures."""


class GitRepositoryError(GitError):
    """Raised when the supplied directory is not a valid Git repository."""


class GitCommandError(GitError):
    """Raised when a Git command fails."""

    def __init__(
        self,
        command: list[str],
        return_code: int,
        stderr: str,
    ) -> None:
        self.command = command
        self.return_code = return_code
        self.stderr = stderr

        super().__init__(
            f"Git command failed (exit code {return_code}): {' '.join(command)}. Error: {stderr}"
        )


class GitCommandTimeoutError(GitError):
    """Raised when a Git command exceeds its configured timeout."""


class CommitResolutionError(GitError):
    """Raised when a commit cannot be resolved."""


class InvalidCommitRangeError(GitError):
    """Raised when the requested commit range is invalid."""
