from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class CommitInfo(BaseModel):
    """Represents metadata for a Git commit."""

    model_config = ConfigDict(extra="forbid")

    sha: str
    short_sha: str

    parent_shas: list[str] = Field(default_factory=list)

    author_name: str
    author_email: str

    authored_at: datetime
    committed_at: datetime

    subject: str
    message: str

    @property
    def is_merge_commit(self) -> bool:
        return len(self.parent_shas) > 1


class CommitRange(BaseModel):
    """Represents the comparison between two commits."""

    model_config = ConfigDict(extra="forbid")

    base_commit: CommitInfo
    target_commit: CommitInfo

    @property
    def is_merge_commit(self) -> bool:
        return self.target_commit.is_merge_commit
