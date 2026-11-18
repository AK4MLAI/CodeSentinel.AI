from pathlib import Path

from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.analysis.statistics_calculator import StatisticsCalculator
from codesentinel.commit_analyzer.classification.change_classifier import ChangeClassifier
from codesentinel.commit_analyzer.classification.file_classifier import FileClassifier
from codesentinel.commit_analyzer.config import CommitAnalyzerConfig
from codesentinel.commit_analyzer.git.commit_resolver import CommitResolver
from codesentinel.commit_analyzer.git.diff_collector import DiffCollector
from codesentinel.commit_analyzer.git.file_change_detector import (
    FileChangeDetector,
)
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.commit_analysis import (
    AnalysisLimitation,
    AnalysisWarning,
    CommitAnalysis,
    ComparisonStrategy,
    RepositoryMetadata,
)
from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange


class CommitAnalyzer:
    """Coordinates deterministic collection of Git facts for a review."""

    # Git's canonical empty-tree object. Comparing it to a root commit produces
    # the complete initial-commit diff without requiring a synthetic commit.
    EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

    def __init__(
        self,
        repository_path: str | Path,
        *,
        configuration: CommitAnalyzerConfig | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        if configuration is not None and config_path is not None:
            raise ValueError("Pass either configuration or config_path, not both.")

        self.config = configuration or (
            CommitAnalyzerConfig.load(config_path)
            if config_path is not None
            else CommitAnalyzerConfig.load_default()
        )
        self.git_client = GitClient(
            repository_path,
            git_executable=self.config.git.executable,
            timeout_seconds=self.config.git.timeout_seconds,
        )
        self.commit_resolver = CommitResolver(self.git_client)
        self.file_change_detector = FileChangeDetector(
            self.git_client,
            rename_threshold=self.config.git.diff.rename_threshold,
        )
        self.diff_collector = DiffCollector(
            self.git_client,
            context_lines=self.config.git.diff.effective_context_lines,
            max_diff_size_bytes=self.config.git.diff.max_diff_size_bytes,
        )
        self.file_classifier = FileClassifier()
        self.change_classifier = ChangeClassifier()
        self.statistics_calculator = StatisticsCalculator()
        self.risk_assessor = RiskAssessor()

    def analyze_latest(self) -> CommitAnalysis:
        """Analyze ``HEAD`` relative to its first parent."""

        return self.analyze_commit("HEAD")

    def analyze_commit(self, revision: str = "HEAD") -> CommitAnalysis:
        """Analyze one commit relative to its first parent.

        A root commit is compared with Git's empty tree. For merge commits the
        first parent is deliberately used, matching the configured initial
        merge strategy.
        """

        target_commit = self.commit_resolver.resolve_commit(revision)
        base_commit = self._resolve_first_parent(target_commit)

        comparison_strategy = (
            ComparisonStrategy.EMPTY_TREE
            if base_commit is None
            else ComparisonStrategy.FIRST_PARENT
        )
        return self._analyze_resolved(base_commit, target_commit, comparison_strategy)

    def analyze_range(
        self,
        base_revision: str,
        target_revision: str = "HEAD",
    ) -> CommitAnalysis:
        """Analyze the ancestor-preserving range from base to target."""

        commit_range = self.commit_resolver.resolve_range(base_revision, target_revision)
        return self._analyze_resolved(
            commit_range.base_commit,
            commit_range.target_commit,
            ComparisonStrategy.EXPLICIT_RANGE,
        )

    def analyze(
        self,
        target_revision: str = "HEAD",
        base_revision: str | None = None,
    ) -> CommitAnalysis:
        """Analyze a commit, or a range when an explicit base is supplied."""

        if base_revision is None:
            return self.analyze_commit(target_revision)

        return self.analyze_range(base_revision, target_revision)

    def _resolve_first_parent(self, target_commit: CommitInfo) -> CommitInfo | None:
        if not target_commit.parent_shas:
            return None

        if self.config.git.analysis.merge_strategy.value != "first_parent":
            raise ValueError("Unsupported merge strategy.")

        return self.commit_resolver.resolve_commit(target_commit.parent_shas[0])

    def _analyze_resolved(
        self,
        base_commit: CommitInfo | None,
        target_commit: CommitInfo,
        comparison_strategy: ComparisonStrategy,
    ) -> CommitAnalysis:
        changes, excluded_paths = self._collect_changes(
            base_commit.sha if base_commit is not None else self.EMPTY_TREE_SHA,
            target_commit.sha,
        )

        file_classifications = self.file_classifier.classify_all(changes)
        file_change_classifications = self.change_classifier.classify_all(
            changes,
            file_classifications,
        )

        statistics = self.statistics_calculator.calculate(changes, file_classifications)

        return CommitAnalysis(
            repository=RepositoryMetadata(
                root=str(self.git_client.get_repository_root()),
                current_branch=self.git_client.get_current_branch(),
            ),
            comparison_strategy=comparison_strategy,
            base_commit=base_commit,
            target_commit=target_commit,
            changes=changes,
            file_classifications=file_classifications,
            file_change_classifications=file_change_classifications,
            change_classifications=self.change_classifier.aggregate(file_change_classifications),
            statistics=statistics,
            risk_assessment=self.risk_assessor.assess(
                changes,
                file_classifications,
                file_change_classifications,
                statistics,
            ),
            warnings=self._collection_warnings(changes),
            limitations=self._collection_limitations(changes, excluded_paths),
        )

    def analyze_changes(
        self,
        base_commit: str,
        target_commit: str,
    ) -> list[FileChange]:
        """Collect changes for already-resolved Git tree identifiers.

        This lower-level method remains available for callers that already
        have a comparison pair. New callers should use ``analyze*`` methods.
        """
        changes, _ = self._collect_changes(base_commit, target_commit)
        return changes

    def _collect_changes(
        self,
        base_commit: str,
        target_commit: str,
    ) -> tuple[list[FileChange], list[str]]:
        detected_changes = self.file_change_detector.detect(
            base_commit,
            target_commit,
        )
        included_changes = []
        excluded_paths = []
        for change in detected_changes:
            paths = [change.path]
            if change.old_path is not None:
                paths.append(change.old_path)

            if any(self.config.analysis.exclusions.is_excluded(path) for path in paths):
                excluded_paths.append(change.path)
            else:
                included_changes.append(change)

        enriched_changes = self.diff_collector.collect(
            base_commit,
            target_commit,
            included_changes,
        )

        return enriched_changes, excluded_paths

    @staticmethod
    def _collection_warnings(changes: list[FileChange]) -> list[AnalysisWarning]:
        truncated_paths = [change.path for change in changes if change.diff_truncated]
        if not truncated_paths:
            return []

        return [
            AnalysisWarning(
                code="DIFF_CONTENT_OMITTED",
                message=(
                    "Diff content and file blobs were omitted after the configured maximum "
                    "diff size was reached."
                ),
                affected_paths=truncated_paths,
            )
        ]

    @staticmethod
    def _collection_limitations(
        changes: list[FileChange],
        excluded_paths: list[str],
    ) -> list[AnalysisLimitation]:
        limitations = []
        if excluded_paths:
            limitations.append(
                AnalysisLimitation(
                    code="EXCLUDED_PATHS",
                    message="Configured exclusion rules omitted changed paths from analysis.",
                    affected_paths=excluded_paths,
                )
            )

        truncated_paths = [change.path for change in changes if change.diff_truncated]
        if truncated_paths:
            limitations.append(
                AnalysisLimitation(
                    code="DIFF_SIZE_LIMIT",
                    message="Configured maximum diff size omitted file diff content from analysis.",
                    affected_paths=truncated_paths,
                )
            )

        return limitations
