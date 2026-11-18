from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.file_change import (
    FileChange,
    FileChangeStatus,
)
from codesentinel.core.exceptions import GitError


class FileChangeDetector:
    """Detects file-level changes between two commits."""

    STATUS_MAP = {
        "A": FileChangeStatus.ADDED,
        "M": FileChangeStatus.MODIFIED,
        "D": FileChangeStatus.DELETED,
        "R": FileChangeStatus.RENAMED,
        "C": FileChangeStatus.COPIED,
        "T": FileChangeStatus.TYPE_CHANGED,
        "U": FileChangeStatus.UNMERGED,
    }

    def __init__(
        self,
        git_client: GitClient,
        rename_threshold: int = 50,
    ) -> None:
        self.git_client = git_client
        self.rename_threshold = rename_threshold

    def _detect_file_modes(
        self,
        base_commit: str,
        target_commit: str,
    ) -> dict[str, tuple[str, str, str, str]]:
        """Retrieve old/new Git modes and object IDs."""

        output = self.git_client.execute_bytes(
            "diff",
            "--raw",
            "--no-abbrev",
            "-z",
            f"--find-renames={self.rename_threshold}%",
            "--find-copies",
            base_commit,
            target_commit,
        )

        tokens = output.split(b"\0")
        if tokens and tokens[-1] == b"":
            tokens.pop()

        metadata_by_path = {}
        index = 0

        while index < len(tokens):
            metadata = tokens[index].decode("ascii")
            index += 1

            fields = metadata.split()

            if len(fields) != 5 or not fields[0].startswith(":"):
                raise GitError(f"Invalid Git raw diff metadata: {metadata!r}")

            old_mode = fields[0][1:]
            new_mode = fields[1]
            old_object_id = fields[2]
            new_object_id = fields[3]
            status_code = fields[4][0]

            if status_code in ("R", "C"):
                if index + 1 >= len(tokens):
                    raise GitError(f"Incomplete rename/copy metadata: {metadata}")

                index += 1
                path = tokens[index].decode("utf-8", errors="surrogateescape")
                index += 1
            else:
                if index >= len(tokens):
                    raise GitError(f"Missing path for metadata: {metadata}")

                path = tokens[index].decode("utf-8", errors="surrogateescape")
                index += 1

            metadata_by_path[path] = (
                old_mode,
                new_mode,
                old_object_id,
                new_object_id,
            )

        return metadata_by_path

    def detect(
        self,
        base_commit: str,
        target_commit: str,
    ) -> list[FileChange]:
        """Identify all changed files between two commits."""

        output = self.git_client.execute_bytes(
            "diff",
            "--name-status",
            "-z",
            f"--find-renames={self.rename_threshold}%",
            "--find-copies",
            base_commit,
            target_commit,
        )

        tokens = output.decode(
            "utf-8",
            errors="surrogateescape",
        ).split("\0")

        tokens = tokens[:-1] if tokens and tokens[-1] == "" else tokens

        changes: list[FileChange] = []

        index = 0

        while index < len(tokens):
            status_token = tokens[index]
            index += 1

            status_code = status_token[0]

            if status_code not in self.STATUS_MAP:
                raise GitError(f"Unsupported Git file status: {status_token}")

            status = self.STATUS_MAP[status_code]

            similarity = None

            if status in (
                FileChangeStatus.RENAMED,
                FileChangeStatus.COPIED,
            ):
                if index + 1 >= len(tokens):
                    raise GitError(f"Incomplete rename/copy information: {status_token}")

                old_path = tokens[index]
                new_path = tokens[index + 1]
                index += 2

                if len(status_token) > 1:
                    similarity = int(status_token[1:])

            else:
                if index >= len(tokens):
                    raise GitError(f"Missing path for Git status: {status_token}")

                old_path = None
                new_path = tokens[index]
                index += 1

            changes.append(
                FileChange(
                    path=new_path,
                    old_path=old_path,
                    status=status,
                    similarity=similarity,
                )
            )

        file_modes = self._detect_file_modes(base_commit, target_commit)

        for change in changes:
            file_metadata = file_modes.get(change.path)

            if file_metadata:
                (
                    change.old_mode,
                    change.new_mode,
                    old_object_id,
                    new_object_id,
                ) = file_metadata

            if change.old_mode == "160000":
                change.old_submodule_commit = old_object_id if old_object_id.strip("0") else None

            if change.new_mode == "160000":
                change.new_submodule_commit = new_object_id if new_object_id.strip("0") else None

        return changes
