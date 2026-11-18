from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class DiffLineType(StrEnum):
    CONTEXT = "CONTEXT"
    ADDED = "ADDED"
    DELETED = "DELETED"


class DiffLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    line_type: DiffLineType

    content: str

    old_line_number: int | None = None
    new_line_number: int | None = None


class DiffHunk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    header: str

    old_start: int
    old_count: int

    new_start: int
    new_count: int

    lines: list[DiffLine] = Field(default_factory=list)

    @property
    def additions(self) -> int:
        return sum(line.line_type == DiffLineType.ADDED for line in self.lines)

    @property
    def deletions(self) -> int:
        return sum(line.line_type == DiffLineType.DELETED for line in self.lines)
