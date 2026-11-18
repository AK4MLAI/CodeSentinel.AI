from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


class RepositoryMetadata(BaseModel):
    """Stable metadata describing the repository that was analyzed."""

    model_config = ConfigDict(extra="forbid")

    root: str
    current_branch: str | None = None


class ComparisonStrategy(StrEnum):
    """The Git-tree comparison used to produce an analysis."""

    FIRST_PARENT = "FIRST_PARENT"
    EXPLICIT_RANGE = "EXPLICIT_RANGE"
    EMPTY_TREE = "EMPTY_TREE"


class FileClassification(BaseModel):
    """A deterministic classification result for one changed file."""

    model_config = ConfigDict(extra="forbid")

    path: str
    language: str | None = None
    file_type: str | None = None
    categories: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)


class ChangeCategory(StrEnum):
    BUSINESS_LOGIC = "BUSINESS_LOGIC"
    API_INTERFACE = "API_INTERFACE"
    DATABASE = "DATABASE"
    AUTHENTICATION_SECURITY = "AUTHENTICATION_SECURITY"
    CONFIGURATION_INFRASTRUCTURE = "CONFIGURATION_INFRASTRUCTURE"
    DEPENDENCY_CHANGE = "DEPENDENCY_CHANGE"
    TESTS = "TESTS"
    DOCUMENTATION = "DOCUMENTATION"
    BUILD_CI = "BUILD_CI"


class ClassificationEvidence(BaseModel):
    """The deterministic rule that supports a classification."""

    model_config = ConfigDict(extra="forbid")

    rule: str
    message: str
    path: str | None = None


class ChangeClassification(BaseModel):
    """An evidence-backed intent or role classification."""

    model_config = ConfigDict(extra="forbid")

    category: ChangeCategory
    affected_paths: list[str] = Field(default_factory=list)
    evidence: list[ClassificationEvidence] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0, le=1)


class FileChangeClassification(BaseModel):
    """All roles identified for one changed file."""

    model_config = ConfigDict(extra="forbid")

    path: str
    classifications: list[ChangeClassification] = Field(default_factory=list)


class LineStatistics(BaseModel):
    """Added, deleted, and total changed lines for an aggregate."""

    model_config = ConfigDict(extra="forbid")

    additions: int = Field(ge=0)
    deletions: int = Field(ge=0)
    changed_lines: int = Field(ge=0)


class FileDiffStatistics(BaseModel):
    """Size metrics for one changed file."""

    model_config = ConfigDict(extra="forbid")

    path: str
    additions: int = Field(ge=0)
    deletions: int = Field(ge=0)
    changed_lines: int = Field(ge=0)
    diff_size_bytes: int = Field(ge=0)


class ChangeStatistics(BaseModel):
    """Aggregate metrics calculated from the collected file changes."""

    model_config = ConfigDict(extra="forbid")

    files_changed: int = Field(ge=0)
    files_added: int = Field(ge=0)
    files_modified: int = Field(ge=0)
    files_deleted: int = Field(ge=0)
    files_renamed: int = Field(ge=0)
    files_copied: int = Field(ge=0)
    files_type_changed: int = Field(ge=0)
    additions: int = Field(ge=0)
    deletions: int = Field(ge=0)
    binary_files: int = Field(ge=0)
    submodule_changes: int = Field(ge=0)
    executable_mode_changes: int = Field(ge=0)
    symbolic_link_changes: int = Field(ge=0)
    total_diff_size_bytes: int = Field(ge=0)
    status_counts: dict[FileChangeStatus, int] = Field(default_factory=dict)
    files_by_language: dict[str, int] = Field(default_factory=dict)
    lines_by_language: dict[str, LineStatistics] = Field(default_factory=dict)
    files_by_category: dict[str, int] = Field(default_factory=dict)
    lines_by_category: dict[str, LineStatistics] = Field(default_factory=dict)
    largest_files: list[FileDiffStatistics] = Field(default_factory=list)
    largest_diffs: list[FileDiffStatistics] = Field(default_factory=list)


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskIndicator(BaseModel):
    """One evidence-backed factor contributing to preliminary review risk."""

    model_config = ConfigDict(extra="forbid")

    code: str
    level: RiskLevel
    message: str
    affected_paths: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """Preliminary deterministic risk assessment, populated by a later stage."""

    model_config = ConfigDict(extra="forbid")

    overall_level: RiskLevel
    indicators: list[RiskIndicator] = Field(default_factory=list)
    summary: str


class AnalysisWarning(BaseModel):
    """A non-fatal problem encountered while collecting analysis data."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    affected_paths: list[str] = Field(default_factory=list)


class AnalysisLimitation(BaseModel):
    """A deliberate limit that affects completeness of the analysis."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    affected_paths: list[str] = Field(default_factory=list)


class CommitAnalysis(BaseModel):
    """Versioned, serializable contract for all Commit Analyzer stages."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    repository: RepositoryMetadata
    comparison_strategy: ComparisonStrategy
    target_commit: CommitInfo
    base_commit: CommitInfo | None = None
    changes: list[FileChange] = Field(default_factory=list)
    file_classifications: list[FileClassification] = Field(default_factory=list)
    file_change_classifications: list[FileChangeClassification] = Field(default_factory=list)
    change_classifications: list[ChangeClassification] = Field(default_factory=list)
    statistics: ChangeStatistics | None = None
    risk_assessment: RiskAssessment | None = None
    warnings: list[AnalysisWarning] = Field(default_factory=list)
    limitations: list[AnalysisLimitation] = Field(default_factory=list)

    @property
    def repository_root(self) -> str:
        """Backward-compatible shortcut for the repository root."""

        return self.repository.root

    @property
    def is_root_commit(self) -> bool:
        """Whether the target has no parent and is compared with an empty tree."""

        return self.base_commit is None

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the analysis using the versioned JSON contract."""

        return self.model_dump_json(indent=indent)

    def write_json(self, output_path: str | Path, *, indent: int | None = 2) -> Path:
        """Write the JSON representation to ``output_path`` and return it."""

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{self.to_json(indent=indent)}\n", encoding="utf-8")
        return path
