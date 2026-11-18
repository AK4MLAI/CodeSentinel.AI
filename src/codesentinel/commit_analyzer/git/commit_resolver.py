from datetime import datetime

from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.commit_info import (
    CommitInfo,
    CommitRange,
)
from codesentinel.core.exceptions import (
    CommitResolutionError,
    InvalidCommitRangeError,
)


class CommitResolver:
    """Resolves Git commits and commit ranges."""

    def __init__(self, git_client: GitClient) -> None:
        self.git_client = git_client

    def resolve_commit(self, revision: str) -> CommitInfo:
        """Resolve a branch, tag, or SHA into commit metadata."""

        if not revision or revision.startswith("-"):
            raise CommitResolutionError(f"Invalid commit reference: {revision!r}")

        try:
            sha = self.git_client.execute(
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{revision}^{{commit}}",
            ).strip()

            output = self.git_client.execute(
                "show",
                "-s",
                "--format=%H%x00%P%x00%an%x00%ae%x00%aI%x00%cI%x00%s%x00%B",
                sha,
            )

            fields = output.rstrip("\n").split("\x00", 7)

            if len(fields) != 8:
                raise CommitResolutionError(f"Unable to parse commit metadata: {revision}")

            (
                full_sha,
                parents,
                author_name,
                author_email,
                authored_at,
                committed_at,
                subject,
                message,
            ) = fields

            return CommitInfo(
                sha=full_sha,
                short_sha=full_sha[:7],
                parent_shas=parents.split() if parents else [],
                author_name=author_name,
                author_email=author_email,
                authored_at=datetime.fromisoformat(authored_at),
                committed_at=datetime.fromisoformat(committed_at),
                subject=subject,
                message=message.strip(),
            )

        except CommitResolutionError:
            raise

        except Exception as exc:
            raise CommitResolutionError(f"Unable to resolve commit: {revision}") from exc

    def resolve_range(
        self,
        base_revision: str,
        target_revision: str = "HEAD",
    ) -> CommitRange:
        """Resolve and validate a base-to-target comparison."""

        if not base_revision or not target_revision:
            raise InvalidCommitRangeError("Both base and target commits are required.")

        base = self.resolve_commit(base_revision)
        target = self.resolve_commit(target_revision)

        if base.sha == target.sha:
            raise InvalidCommitRangeError("Base and target commits are identical.")

        try:
            self.git_client.execute(
                "merge-base",
                "--is-ancestor",
                base.sha,
                target.sha,
            )

        except Exception as exc:
            raise InvalidCommitRangeError(
                f"Base commit {base.short_sha} is not an ancestor "
                f"of target commit {target.short_sha}."
            ) from exc

        return CommitRange(
            base_commit=base,
            target_commit=target,
        )
