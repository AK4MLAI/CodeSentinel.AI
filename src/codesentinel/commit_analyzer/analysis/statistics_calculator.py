from collections import Counter, defaultdict

from codesentinel.commit_analyzer.models.commit_analysis import (
    ChangeStatistics,
    FileClassification,
    FileDiffStatistics,
    LineStatistics,
)
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


class StatisticsCalculator:
    """Calculate deterministic aggregate metrics for collected changes."""

    LARGEST_DIFF_LIMIT = 10
    UNKNOWN_LANGUAGE = "Unknown"
    OTHER_CATEGORY = "other"

    def calculate(
        self,
        changes: list[FileChange],
        file_classifications: list[FileClassification],
    ) -> ChangeStatistics:
        """Calculate file, line, type, and size statistics."""

        classifications_by_path = {
            classification.path: classification for classification in file_classifications
        }
        status_counts = Counter(change.status for change in changes)
        files_by_language: Counter[str] = Counter()
        files_by_category: Counter[str] = Counter()
        lines_by_language: defaultdict[str, Counter[str]] = defaultdict(Counter)
        lines_by_category: defaultdict[str, Counter[str]] = defaultdict(Counter)
        file_diffs: list[FileDiffStatistics] = []

        for change in changes:
            classification = classifications_by_path[change.path]
            additions = change.additions
            deletions = change.deletions
            diff_size_bytes = change.diff_size_bytes or len((change.raw_diff or "").encode("utf-8"))
            file_diffs.append(
                FileDiffStatistics(
                    path=change.path,
                    additions=additions,
                    deletions=deletions,
                    changed_lines=additions + deletions,
                    diff_size_bytes=diff_size_bytes,
                )
            )

            language = classification.language or self.UNKNOWN_LANGUAGE
            files_by_language[language] += 1
            self._add_line_counts(lines_by_language[language], additions, deletions)

            categories = classification.categories or [self.OTHER_CATEGORY]
            for category in categories:
                files_by_category[category] += 1
                self._add_line_counts(lines_by_category[category], additions, deletions)

        return ChangeStatistics(
            files_changed=len(changes),
            files_added=status_counts[FileChangeStatus.ADDED],
            files_modified=status_counts[FileChangeStatus.MODIFIED],
            files_deleted=status_counts[FileChangeStatus.DELETED],
            files_renamed=status_counts[FileChangeStatus.RENAMED],
            files_copied=status_counts[FileChangeStatus.COPIED],
            files_type_changed=status_counts[FileChangeStatus.TYPE_CHANGED],
            additions=sum(change.additions for change in changes),
            deletions=sum(change.deletions for change in changes),
            binary_files=sum(change.is_binary for change in changes),
            submodule_changes=sum(change.is_submodule for change in changes),
            executable_mode_changes=sum(
                self._has_executable_mode_change(change) for change in changes
            ),
            symbolic_link_changes=sum(self._is_symbolic_link_change(change) for change in changes),
            total_diff_size_bytes=sum(item.diff_size_bytes for item in file_diffs),
            status_counts={status: status_counts[status] for status in FileChangeStatus},
            files_by_language=dict(sorted(files_by_language.items())),
            lines_by_language=self._build_line_statistics(lines_by_language),
            files_by_category=dict(sorted(files_by_category.items())),
            lines_by_category=self._build_line_statistics(lines_by_category),
            largest_files=self._largest_files(file_diffs),
            largest_diffs=self._largest_diffs(file_diffs),
        )

    @staticmethod
    def _add_line_counts(counter: Counter[str], additions: int, deletions: int) -> None:
        counter["additions"] += additions
        counter["deletions"] += deletions

    @staticmethod
    def _build_line_statistics(
        counts: defaultdict[str, Counter[str]],
    ) -> dict[str, LineStatistics]:
        return {
            key: LineStatistics(
                additions=value["additions"],
                deletions=value["deletions"],
                changed_lines=value["additions"] + value["deletions"],
            )
            for key, value in sorted(counts.items())
        }

    def _largest_files(self, file_diffs: list[FileDiffStatistics]) -> list[FileDiffStatistics]:
        return sorted(
            file_diffs,
            key=lambda item: (-item.changed_lines, -item.diff_size_bytes, item.path),
        )[: self.LARGEST_DIFF_LIMIT]

    def _largest_diffs(self, file_diffs: list[FileDiffStatistics]) -> list[FileDiffStatistics]:
        return sorted(
            file_diffs,
            key=lambda item: (-item.diff_size_bytes, -item.changed_lines, item.path),
        )[: self.LARGEST_DIFF_LIMIT]

    @staticmethod
    def _has_executable_mode_change(change: FileChange) -> bool:
        old_is_executable = StatisticsCalculator._is_executable(change.old_mode)
        new_is_executable = StatisticsCalculator._is_executable(change.new_mode)
        return old_is_executable != new_is_executable

    @staticmethod
    def _is_executable(mode: str | None) -> bool:
        return mode is not None and bool(int(mode, 8) & 0o111)

    @staticmethod
    def _is_symbolic_link_change(change: FileChange) -> bool:
        return change.old_mode == "120000" or change.new_mode == "120000"
