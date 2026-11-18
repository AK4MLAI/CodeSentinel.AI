import re
from pathlib import PurePosixPath

from codesentinel.commit_analyzer.models.commit_analysis import (
    ChangeStatistics,
    FileChangeClassification,
    FileClassification,
    RiskAssessment,
    RiskIndicator,
    RiskLevel,
)
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


class RiskAssessor:
    """Assess review scope from deterministic, objective change signals."""

    SECRET_PATH_TERMS = {"credential", "credentials", "password", "secret", "secrets"}
    INFRASTRUCTURE_PATH_TERMS = {
        "ansible",
        "helm",
        "infra",
        "infrastructure",
        "k8s",
        "kubernetes",
        "terraform",
    }
    SECRET_FILENAME_SUFFIXES = (".key", ".pem", ".p12", ".pfx")
    SECRET_VALUE_PATTERN = re.compile(
        r"(?:api[_-]?key|password|secret|token)\s*[:=]\s*[^\s#]+",
        re.IGNORECASE,
    )

    MEDIUM_CHANGE_FILES = 25
    HIGH_CHANGE_FILES = 75
    MEDIUM_CHANGED_LINES = 500
    HIGH_CHANGED_LINES = 2_000
    MEDIUM_DIFF_BYTES = 250_000
    HIGH_DIFF_BYTES = 1_000_000

    def assess(
        self,
        changes: list[FileChange],
        file_classifications: list[FileClassification],
        file_change_classifications: list[FileChangeClassification],
        statistics: ChangeStatistics,
    ) -> RiskAssessment:
        """Produce risk indicators without making code-review findings."""

        classifications_by_path = {
            classification.path: classification for classification in file_classifications
        }
        roles_by_path = {
            classification.path: classification for classification in file_change_classifications
        }
        indicators: list[RiskIndicator] = []

        self._add_authentication_indicator(indicators, roles_by_path)
        self._add_secret_indicator(indicators, changes)
        self._add_configuration_indicator(indicators, classifications_by_path)
        self._add_migration_indicator(indicators, classifications_by_path)
        self._add_dependency_indicator(indicators, classifications_by_path)
        self._add_ci_indicator(indicators, classifications_by_path)
        self._add_infrastructure_indicator(indicators, changes)
        self._add_large_change_indicator(indicators, statistics)
        self._add_binary_indicator(indicators, changes)
        self._add_deleted_test_indicator(indicators, changes, classifications_by_path)
        self._add_submodule_indicator(indicators, changes)

        overall_level = self._overall_level(indicators)
        return RiskAssessment(
            overall_level=overall_level,
            indicators=indicators,
            summary=self._summary(overall_level, indicators),
        )

    def _add_authentication_indicator(
        self,
        indicators: list[RiskIndicator],
        roles_by_path: dict[str, FileChangeClassification],
    ) -> None:
        paths = [
            path
            for path, result in roles_by_path.items()
            if any(role.category == "AUTHENTICATION_SECURITY" for role in result.classifications)
        ]
        self._add_indicator(
            indicators,
            code="AUTHENTICATION_SECURITY_CHANGE",
            level=RiskLevel.HIGH,
            paths=paths,
            message="Authentication or security-related code changed.",
            signals=["authentication/security role classification"],
        )

    def _add_secret_indicator(
        self,
        indicators: list[RiskIndicator],
        changes: list[FileChange],
    ) -> None:
        paths = []
        signals = []
        for change in changes:
            path = change.path.replace("\\", "/")
            filename = PurePosixPath(path).name.lower()
            parts = {part.lower() for part in PurePosixPath(path).parts}
            content = change.new_content or ""
            if (
                filename == ".env"
                or bool(parts & self.SECRET_PATH_TERMS)
                or filename.endswith(self.SECRET_FILENAME_SUFFIXES)
            ):
                paths.append(change.path)
                signals.append("secret-bearing path or filename")
            elif self.SECRET_VALUE_PATTERN.search(content):
                paths.append(change.path)
                signals.append("secret assignment pattern in changed content")

        self._add_indicator(
            indicators,
            code="POTENTIAL_SECRET_MATERIAL",
            level=RiskLevel.HIGH,
            paths=paths,
            message="Potential secret-bearing material changed; values were not evaluated.",
            signals=signals,
        )

    def _add_configuration_indicator(
        self,
        indicators: list[RiskIndicator],
        classifications_by_path: dict[str, FileClassification],
    ) -> None:
        paths = [
            path
            for path, classification in classifications_by_path.items()
            if "config" in classification.categories
        ]
        self._add_indicator(
            indicators,
            code="CONFIGURATION_CHANGE",
            level=RiskLevel.LOW,
            paths=paths,
            message="Configuration files changed.",
            signals=["configuration file classification"],
        )

    def _add_migration_indicator(
        self,
        indicators: list[RiskIndicator],
        classifications_by_path: dict[str, FileClassification],
    ) -> None:
        paths = [
            path
            for path, classification in classifications_by_path.items()
            if "migration" in classification.categories
        ]
        self._add_indicator(
            indicators,
            code="DATABASE_MIGRATION_CHANGE",
            level=RiskLevel.HIGH,
            paths=paths,
            message="Database migration files changed.",
            signals=["migration file classification"],
        )

    def _add_dependency_indicator(
        self,
        indicators: list[RiskIndicator],
        classifications_by_path: dict[str, FileClassification],
    ) -> None:
        paths = [
            path
            for path, classification in classifications_by_path.items()
            if "dependency_manifest" in classification.categories
        ]
        self._add_indicator(
            indicators,
            code="DEPENDENCY_CHANGE",
            level=RiskLevel.MEDIUM,
            paths=paths,
            message="Dependency manifest or lock files changed.",
            signals=["dependency manifest classification"],
        )

    def _add_ci_indicator(
        self,
        indicators: list[RiskIndicator],
        classifications_by_path: dict[str, FileClassification],
    ) -> None:
        paths = [
            path
            for path, classification in classifications_by_path.items()
            if "build_ci" in classification.categories
        ]
        self._add_indicator(
            indicators,
            code="BUILD_CI_CHANGE",
            level=RiskLevel.MEDIUM,
            paths=paths,
            message="Build or continuous-integration files changed.",
            signals=["build/CI file classification"],
        )

    def _add_infrastructure_indicator(
        self,
        indicators: list[RiskIndicator],
        changes: list[FileChange],
    ) -> None:
        paths = []
        for change in changes:
            path = change.path.replace("\\", "/")
            parts = {part.lower() for part in PurePosixPath(path).parts}
            if bool(parts & self.INFRASTRUCTURE_PATH_TERMS) or path.endswith((".tf", ".tfvars")):
                paths.append(change.path)

        self._add_indicator(
            indicators,
            code="INFRASTRUCTURE_CHANGE",
            level=RiskLevel.HIGH,
            paths=paths,
            message="Infrastructure-as-code or infrastructure files changed.",
            signals=["infrastructure path or file extension"],
        )

    def _add_large_change_indicator(
        self,
        indicators: list[RiskIndicator],
        statistics: ChangeStatistics,
    ) -> None:
        changed_lines = statistics.additions + statistics.deletions
        is_high = (
            statistics.files_changed >= self.HIGH_CHANGE_FILES
            or changed_lines >= self.HIGH_CHANGED_LINES
            or statistics.total_diff_size_bytes >= self.HIGH_DIFF_BYTES
        )
        is_medium = (
            statistics.files_changed >= self.MEDIUM_CHANGE_FILES
            or changed_lines >= self.MEDIUM_CHANGED_LINES
            or statistics.total_diff_size_bytes >= self.MEDIUM_DIFF_BYTES
        )
        if not is_medium:
            return

        level = RiskLevel.HIGH if is_high else RiskLevel.MEDIUM
        signals = [
            f"files changed: {statistics.files_changed}",
            f"changed lines: {changed_lines}",
            f"diff size bytes: {statistics.total_diff_size_bytes}",
        ]
        indicators.append(
            RiskIndicator(
                code="LARGE_CHANGESET",
                level=level,
                message="The change volume exceeds the configured deterministic threshold.",
                signals=signals,
            )
        )

    def _add_binary_indicator(
        self, indicators: list[RiskIndicator], changes: list[FileChange]
    ) -> None:
        paths = [change.path for change in changes if change.is_binary]
        self._add_indicator(
            indicators,
            code="BINARY_FILE_CHANGE",
            level=RiskLevel.MEDIUM,
            paths=paths,
            message="Binary files changed and do not have line-level diff analysis.",
            signals=["binary file metadata"],
        )

    def _add_deleted_test_indicator(
        self,
        indicators: list[RiskIndicator],
        changes: list[FileChange],
        classifications_by_path: dict[str, FileClassification],
    ) -> None:
        paths = [
            change.path
            for change in changes
            if change.status == FileChangeStatus.DELETED
            and "test" in classifications_by_path[change.path].categories
        ]
        self._add_indicator(
            indicators,
            code="DELETED_TEST",
            level=RiskLevel.MEDIUM,
            paths=paths,
            message="Test files were deleted.",
            signals=["deleted file with test classification"],
        )

    def _add_submodule_indicator(
        self,
        indicators: list[RiskIndicator],
        changes: list[FileChange],
    ) -> None:
        paths = [change.path for change in changes if change.is_submodule]
        self._add_indicator(
            indicators,
            code="SUBMODULE_UPDATE",
            level=RiskLevel.MEDIUM,
            paths=paths,
            message="Git submodule commit references changed.",
            signals=["submodule mode metadata"],
        )

    @staticmethod
    def _add_indicator(
        indicators: list[RiskIndicator],
        *,
        code: str,
        level: RiskLevel,
        paths: list[str],
        message: str,
        signals: list[str],
    ) -> None:
        if not paths:
            return

        indicators.append(
            RiskIndicator(
                code=code,
                level=level,
                message=message,
                affected_paths=sorted(set(paths)),
                signals=sorted(set(signals)),
            )
        )

    @staticmethod
    def _overall_level(indicators: list[RiskIndicator]) -> RiskLevel:
        levels = {
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.HIGH: 3,
            RiskLevel.CRITICAL: 4,
        }
        return max(
            (indicator.level for indicator in indicators), key=levels.get, default=RiskLevel.LOW
        )

    @staticmethod
    def _summary(overall_level: RiskLevel, indicators: list[RiskIndicator]) -> str:
        if not indicators:
            return "Overall risk is LOW; no deterministic risk indicators were triggered."

        return (
            f"Overall risk is {overall_level}; "
            f"{len(indicators)} deterministic risk indicator(s) were triggered."
        )
