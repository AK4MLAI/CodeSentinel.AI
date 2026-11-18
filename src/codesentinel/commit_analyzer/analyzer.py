from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.analysis.statistics_calculator import StatisticsCalculator
from codesentinel.commit_analyzer.classification.change_classifier import ChangeClassifier
from codesentinel.commit_analyzer.classification.file_classifier import FileClassifier
from codesentinel.commit_analyzer.git.commit_resolver import CommitResolver
from codesentinel.commit_analyzer.git.diff_collector import DiffCollector
from codesentinel.commit_analyzer.git.file_change_detector import (
    FileChangeDetector,
)
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.commit_analysis import (
    CommitAnalysis,
    RepositoryMetadata,
)
from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange


class CommitAnalyzer:
    """Coordinates deterministic collection of Git facts for a review."""

    # Git's canonical empty-tree object. Comparing it to a root commit produces
    # the complete initial-commit diff without requiring a synthetic commit.
    EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

    def __init__(self, repository_path: str) -> None:
        self.git_client = GitClient(repository_path)
        self.commit_resolver = CommitResolver(self.git_client)
        self.file_change_detector = FileChangeDetector(self.git_client)
        self.diff_collector = DiffCollector(self.git_client)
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

        return self._analyze_resolved(base_commit, target_commit)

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

        return self.commit_resolver.resolve_commit(target_commit.parent_shas[0])

    def _analyze_resolved(
        self,
        base_commit: CommitInfo | None,
        target_commit: CommitInfo,
    ) -> CommitAnalysis:
        changes = self.analyze_changes(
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
        changes = self.file_change_detector.detect(
            base_commit,
            target_commit,
        )

        enriched_changes = self.diff_collector.collect(
            base_commit,
            target_commit,
            changes,
        )

        return enriched_changes
