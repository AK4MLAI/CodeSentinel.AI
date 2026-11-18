from enum import StrEnum
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from codesentinel.core.exceptions import ConfigurationError


class DiffSettings(BaseModel):
    """Git diff settings used by the Commit Analyzer."""

    model_config = ConfigDict(extra="ignore")

    rename_threshold: int = Field(default=50, ge=0, le=100)
    include_context: bool = True
    context_lines: int = Field(default=3, ge=0)
    max_diff_size_mb: float = Field(default=20, gt=0)

    @property
    def max_diff_size_bytes(self) -> int:
        return int(self.max_diff_size_mb * 1024 * 1024)

    @property
    def effective_context_lines(self) -> int:
        return self.context_lines if self.include_context else 0


class GitSettings(BaseModel):
    """Git executable and collection settings."""

    model_config = ConfigDict(extra="ignore")

    executable: str = "git"
    timeout_seconds: int = Field(default=60, gt=0)
    diff: DiffSettings = Field(default_factory=DiffSettings)
    analysis: "GitAnalysisSettings" = Field(default_factory=lambda: GitAnalysisSettings())


class MergeStrategy(StrEnum):
    """Supported strategy for reviewing one merge commit."""

    FIRST_PARENT = "first_parent"


class GitAnalysisSettings(BaseModel):
    """Git comparison settings for commit analysis."""

    model_config = ConfigDict(extra="ignore")

    merge_strategy: MergeStrategy = MergeStrategy.FIRST_PARENT


class ExclusionSettings(BaseModel):
    """Path rules for files that must not be analyzed."""

    model_config = ConfigDict(extra="forbid")

    directories: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)

    def is_excluded(self, path: str) -> bool:
        """Return whether a Git-relative path matches an exclusion rule."""

        normalized_path = path.replace("\\", "/")
        path_object = PurePosixPath(normalized_path)
        filename = path_object.name
        path_parts = path_object.parts

        for directory in self.directories:
            directory_parts = PurePosixPath(directory.replace("\\", "/")).parts
            if directory_parts and path_parts[: len(directory_parts)] == directory_parts:
                return True
            if len(directory_parts) == 1 and directory_parts[0] in path_parts:
                return True

        return any(
            fnmatch(normalized_path, pattern) or fnmatch(filename, pattern)
            for pattern in self.files
        )


class AnalysisSettings(BaseModel):
    """Commit Analyzer analysis settings."""

    model_config = ConfigDict(extra="ignore")

    exclusions: ExclusionSettings = Field(default_factory=ExclusionSettings)


class CommitAnalyzerConfig(BaseModel):
    """Validated, LLM-independent configuration for Commit Analyzer."""

    model_config = ConfigDict(extra="ignore")

    git: GitSettings = Field(default_factory=GitSettings)
    analysis: AnalysisSettings = Field(default_factory=AnalysisSettings)

    @classmethod
    def load(cls, path: str | Path) -> "CommitAnalyzerConfig":
        """Load and validate a YAML configuration file."""

        config_path = Path(path)
        try:
            data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ConfigurationError(f"Unable to read configuration: {config_path}") from exc
        except yaml.YAMLError as exc:
            raise ConfigurationError(f"Invalid YAML configuration: {config_path}") from exc

        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigurationError("Configuration root must be a YAML mapping.")

        try:
            return cls.model_validate(cast_config(data))
        except ValidationError as exc:
            raise ConfigurationError(f"Invalid configuration: {config_path}") from exc

    @classmethod
    def load_default(cls) -> "CommitAnalyzerConfig":
        """Load the repository's default deterministic analyzer configuration."""

        return cls.load(Path(__file__).resolve().parents[3] / "config" / "default.yaml")


def cast_config(data: dict[str, Any]) -> dict[str, Any]:
    """Keep the YAML boundary explicit for static type checkers."""

    return data
