import re

from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.diff_hunk import (
    DiffHunk,
    DiffLine,
    DiffLineType,
)
from codesentinel.commit_analyzer.models.file_change import (
    FileChange,
    FileChangeStatus,
)

HUNK_PATTERN = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? "
    r"\+(\d+)(?:,(\d+))? @@"
)


class DiffCollector:
    """Collects and parses complete file-level Git diffs."""

    def __init__(
        self,
        git_client: GitClient,
        context_lines: int = 3,
        max_diff_size_bytes: int | None = None,
    ) -> None:
        self.git_client = git_client
        self.context_lines = context_lines
        self.max_diff_size_bytes = max_diff_size_bytes

    def collect(
        self,
        base_commit: str,
        target_commit: str,
        changes: list[FileChange],
    ) -> list[FileChange]:
        """Enrich detected file changes with diffs and contents."""

        results = []
        collected_diff_size = 0

        for change in changes:
            enriched = change.model_copy(deep=True)

            pathspecs = []

            if change.old_path is not None:
                pathspecs.append(change.old_path)

            pathspecs.append(change.path)

            raw_diff_bytes = self.git_client.execute_bytes(
                "diff",
                "--no-ext-diff",
                "--no-color",
                "--no-textconv",
                f"--unified={self.context_lines}",
                base_commit,
                target_commit,
                "--",
                *pathspecs,
            )

            enriched.diff_size_bytes = len(raw_diff_bytes)
            enriched.is_binary = (
                b"Binary files " in raw_diff_bytes or b"GIT binary patch" in raw_diff_bytes
            )

            if (
                self.max_diff_size_bytes is not None
                and collected_diff_size + enriched.diff_size_bytes > self.max_diff_size_bytes
            ):
                enriched.diff_truncated = True
                results.append(enriched)
                continue

            collected_diff_size += enriched.diff_size_bytes

            raw_diff = raw_diff_bytes.decode(
                "utf-8",
                errors="replace",
            )

            enriched.raw_diff = raw_diff

            # Submodules reference Git commits, not ordinary file blobs.
            if enriched.is_submodule:
                enriched.is_binary = False
                enriched.old_content = None
                enriched.new_content = None
                enriched.hunks = []
                enriched.additions = 0
                enriched.deletions = 0

                results.append(enriched)
                continue

            if not enriched.is_binary:
                enriched.hunks = self.parse_hunks(raw_diff)

            enriched.additions = sum(hunk.additions for hunk in enriched.hunks)

            enriched.deletions = sum(hunk.deletions for hunk in enriched.hunks)

            if not enriched.is_binary:
                enriched.old_content = self._read_content(
                    base_commit,
                    change.old_path or change.path,
                    allow_missing=change.status
                    in (FileChangeStatus.ADDED, FileChangeStatus.COPIED),
                )

                enriched.new_content = self._read_content(
                    target_commit,
                    change.path,
                    allow_missing=change.status == FileChangeStatus.DELETED,
                )

            results.append(enriched)

        return results

    def _read_content(
        self,
        commit: str,
        path: str,
        allow_missing: bool = False,
    ) -> str | None:
        """Read a file directly from a Git commit."""

        try:
            content = self.git_client.execute_bytes(
                "cat-file",
                "blob",
                f"{commit}:{path}",
            )

            if b"\0" in content:
                return None

            return content.decode(
                "utf-8",
                errors="replace",
            )

        except Exception:
            if allow_missing:
                return None

            raise

    @staticmethod
    def parse_hunks(raw_diff: str) -> list[DiffHunk]:
        """Parse unified diff into structured hunks."""

        hunks: list[DiffHunk] = []

        current_hunk: DiffHunk | None = None

        old_line_number = 0
        new_line_number = 0

        for line in raw_diff.splitlines():
            if line.startswith("diff --git "):
                current_hunk = None
                continue

            if line.startswith("--- ") or line.startswith("+++ "):
                continue

            match = HUNK_PATTERN.match(line)

            if match:
                old_start = int(match.group(1))
                old_count = int(match.group(2) or 1)

                new_start = int(match.group(3))
                new_count = int(match.group(4) or 1)

                current_hunk = DiffHunk(
                    header=line,
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                )

                hunks.append(current_hunk)

                old_line_number = old_start
                new_line_number = new_start

                continue

            if current_hunk is None:
                continue

            if line.startswith("\\ No newline at end of file"):
                continue

            if line.startswith(" "):
                current_hunk.lines.append(
                    DiffLine(
                        line_type=DiffLineType.CONTEXT,
                        content=line[1:],
                        old_line_number=old_line_number,
                        new_line_number=new_line_number,
                    )
                )

                old_line_number += 1
                new_line_number += 1

            elif line.startswith("+"):
                current_hunk.lines.append(
                    DiffLine(
                        line_type=DiffLineType.ADDED,
                        content=line[1:],
                        new_line_number=new_line_number,
                    )
                )

                new_line_number += 1

            elif line.startswith("-"):
                current_hunk.lines.append(
                    DiffLine(
                        line_type=DiffLineType.DELETED,
                        content=line[1:],
                        old_line_number=old_line_number,
                    )
                )

                old_line_number += 1

        return hunks
