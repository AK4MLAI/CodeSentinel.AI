from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.models.commit_analysis import ChangeCategory, RiskLevel
from codesentinel.commit_analyzer.models.file_change import FileChangeStatus

Side = Literal["base", "target"]


class Location(BaseModel):
    side: Side
    path: str
    line: int


class Symbol(BaseModel):
    name: str
    kind: str
    location: Location
    end_line: int
    is_test: bool


class ChangedFile(BaseModel):
    id: str
    path: str
    old_path: str | None
    status: FileChangeStatus
    categories: list[ChangeCategory]
    changed_symbols: list[Symbol] = Field(default_factory=list)


class Relationship(StrEnum):
    CALLS = "calls"
    METHOD_REFERENCE = "method_reference"
    REFERENCES = "references"
    EXTENDS = "extends"
    IMPLEMENTS = "implements"
    OVERRIDES = "overrides"
    IMPLEMENTS_METHOD = "implements_method"
    DECLARED_IN = "declared_in"


class DependencyStep(BaseModel):
    source: Symbol
    relationship: Relationship
    target: Symbol
    evidence: Location


class DependencyPath(BaseModel):
    id: str
    root: Symbol
    related: Symbol
    steps: list[DependencyStep]


class Snippet(BaseModel):
    id: str
    location: Location
    end_line: int
    source: str
    evidence_ids: list[str]


class ContextGap(BaseModel):
    code: str
    message: str
    path: str | None = None
    side: Side | None = None
    line: int | None = None


class ReviewAgent(StrEnum):
    ARCHITECTURE = "architecture"
    DATABASE = "database"
    SECURITY = "security"
    PERFORMANCE = "performance"
    CONCURRENCY = "concurrency"
    ERROR_HANDLING = "error_handling"
    TESTING = "testing"
    MAINTAINABILITY = "maintainability"
    STANDARDS = "standards"


class ReviewRoute(BaseModel):
    agent: ReviewAgent
    decision: Literal["recommended", "not_indicated", "not_assessed"]
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)


class ImpactRisk(BaseModel):
    level: RiskLevel | None
    source: Literal["logging_only", "model", "commit_analyzer", "unavailable"]
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)


class ContextReport(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    commit: str
    base_commit: str | None
    status: Literal["complete", "partial", "failed", "skipped"] = "skipped"
    model_status: Literal["complete", "failed", "skipped"] = "skipped"
    changes: list[ChangedFile] = Field(default_factory=list)
    direct_dependencies: list[DependencyPath] = Field(default_factory=list)
    indirect_dependencies: list[DependencyPath] = Field(default_factory=list)
    related_tests: list[Symbol] = Field(default_factory=list)
    snippets: list[Snippet] = Field(default_factory=list)
    model_evidence_ids: list[str] = Field(default_factory=list)
    recommended_snippet_ids: list[str] = Field(default_factory=list)
    gaps: list[ContextGap] = Field(default_factory=list)
    risk: ImpactRisk = Field(
        default_factory=lambda: ImpactRisk(
            level=None,
            source="unavailable",
            reason="No assessed changes.",
        )
    )
    routes: list[ReviewRoute] = Field(default_factory=list)


class ModelRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: ReviewAgent
    reason: str = Field(min_length=1, max_length=300)
    evidence_ids: list[str] = Field(min_length=1, max_length=6)


class ModelAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_level: RiskLevel
    risk_reason: str = Field(min_length=1, max_length=400)
    risk_evidence_ids: list[str] = Field(min_length=1, max_length=6)
    recommendations: list[ModelRecommendation] = Field(max_length=9)
    relevant_snippet_ids: list[str] = Field(max_length=12)
