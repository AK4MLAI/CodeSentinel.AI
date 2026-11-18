from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.models.diff_hunk import DiffHunk


class FileChangeStatus(StrEnum):
    ADDED = "ADDED"
    MODIFIED = "MODIFIED"
    DELETED = "DELETED"
    RENAMED = "RENAMED"
    COPIED = "COPIED"
    TYPE_CHANGED = "TYPE_CHANGED"
    UNMERGED = "UNMERGED"


class FileChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str

    old_path: str | None = None

    status: FileChangeStatus

    similarity: int | None = None

    additions: int = 0
    deletions: int = 0

    is_binary: bool = False

    old_mode: str | None = None
    new_mode: str | None = None

    old_content: str | None = None
    new_content: str | None = None

    raw_diff: str | None = None

    diff_size_bytes: int = 0
    diff_truncated: bool = False

    hunks: list[DiffHunk] = Field(default_factory=list)

    old_submodule_commit: str | None = None
    new_submodule_commit: str | None = None

    @property
    def is_submodule(self) -> bool:
        return self.old_mode == "160000" or self.new_mode == "160000"
