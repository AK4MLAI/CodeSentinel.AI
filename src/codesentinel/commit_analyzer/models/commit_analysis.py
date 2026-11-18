from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange


class CommitAnalysis(BaseModel):
    """The Git facts collected for a single commit or commit-range review.

    This is intentionally limited to orchestration output. Classifications,
    statistics, and risk indicators are added by later Commit Analyzer stages.
    """

    model_config = ConfigDict(extra="forbid")

    repository_root: str
    target_commit: CommitInfo
    base_commit: CommitInfo | None = None
    changes: list[FileChange] = Field(default_factory=list)

    @property
    def is_root_commit(self) -> bool:
        """Whether the target has no parent and is compared with an empty tree."""

        return self.base_commit is None
