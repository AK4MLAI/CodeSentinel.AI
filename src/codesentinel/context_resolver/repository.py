import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.config import ExclusionSettings
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.diff_hunk import DiffLineType
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus
from codesentinel.context_resolver.graph import JavaGraph, search_terms
from codesentinel.context_resolver.java import Declaration, JavaFile
from codesentinel.context_resolver.models import ContextGap, Side
from codesentinel.core.exceptions import CodeSentinelError, GitCommandError

MAX_FILES_PER_SIDE = 48
MAX_FILE_BYTES = 128 * 1024
MAX_SEARCH_TERMS = 24
MAX_ROOTS_PER_SIDE = 48
_SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")


@dataclass
class Snapshot:
    git: GitClient
    revision: str
    side: Side
    exclusions: ExclusionSettings
    gaps: list[ContextGap]
    blocked_paths: set[str]
    files: dict[str, JavaFile] = field(default_factory=dict)
    attempted: set[str] = field(default_factory=set)
    searched: set[str] = field(default_factory=set)
    roots: dict[Declaration, list[int]] = field(default_factory=dict)
    changed_lines: dict[str, list[int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not _SHA.fullmatch(self.revision):
            raise CodeSentinelError(f"Expected a full Git commit ID for the {self.side} snapshot.")
        if (
            self.git.execute(
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{self.revision}^{{commit}}",
            ).strip()
            != self.revision
        ):
            raise CodeSentinelError(f"The {self.side} snapshot must identify a Git commit.")

    def gap(
        self,
        code: str,
        message: str,
        path: str | None = None,
        at: int | None = None,
    ) -> None:
        gap = ContextGap(code=code, message=message, path=path, side=self.side, line=at)
        if gap not in self.gaps:
            self.gaps.append(gap)

    def allowed(self, path: str) -> bool:
        return (
            is_java(path) and path not in self.blocked_paths and not excluded(path, self.exclusions)
        )

    def read(self, path: str) -> JavaFile | None:
        if path in self.attempted:
            return self.files.get(path)
        if len(self.attempted) >= MAX_FILES_PER_SIDE:
            self.gap("FILE_BUDGET", "The Java file budget for this snapshot was reached.")
            return None
        self.attempted.add(path)
        obj = f"{self.revision}:{path}"
        try:
            size = int(self.git.execute("cat-file", "-s", obj))
            if size > MAX_FILE_BYTES:
                self.gap("FILE_SIZE", "Java blob exceeds the per-file byte limit.", path)
                return None
            source = self.git.execute_bytes("cat-file", "blob", obj)
        except GitCommandError:
            self.gap("BLOB_UNAVAILABLE", "Could not read the Java blob at this revision.", path)
            return None
        try:
            source.decode("utf-8")
        except UnicodeDecodeError:
            self.gap("ENCODING", "Java blob is not valid UTF-8.", path)
            return None
        file = JavaFile(path, self.side, source)
        if file.tree.root_node.has_error:
            self.gap("JAVA_PARSE_ERROR", "Could not parse the Java source.", path)
            return None
        self.files[path] = file
        return file

    def add_roots(self, roots: dict[Declaration, list[int]]) -> None:
        for item, lines in roots.items():
            if item in self.roots:
                self.roots[item] = sorted(set(self.roots[item]) | set(lines))
            elif len(self.roots) < MAX_ROOTS_PER_SIDE:
                self.roots[item] = lines
            else:
                self.gap("SYMBOL_BUDGET", "The changed Java declaration budget was reached.")
                break

    def discover(self, items: Iterable[Declaration]) -> None:
        terms = [term for term in search_terms(items) if term not in self.searched]
        if not terms:
            return
        if len(terms) > MAX_SEARCH_TERMS:
            self.gap("SEARCH_BUDGET", "Not all Java symbol search terms fit the search budget.")
        terms = terms[:MAX_SEARCH_TERMS]
        self.searched.update(terms)
        args = [arg for term in terms for arg in ("-e", term)]
        try:
            output = self.git.execute_bytes(
                "grep",
                "--no-textconv",
                "-IlzwF",
                "--full-name",
                *args,
                self.revision,
                "--",
                ":(glob)**/*.java",
            )
        except GitCommandError as exc:
            if exc.return_code != 1 or exc.stderr:
                raise
            return  # Git grep exits with 1 when no paths match.
        revision_prefix = f"{self.revision}:".encode()
        null_prefix = f"{self.revision}\0".encode()
        # With -z, Git separates the tree object, path, and the next match with NUL.
        output = output.replace(null_prefix, revision_prefix)
        for entry in output.split(b"\0"):
            if not entry:
                continue
            if not entry.startswith(revision_prefix):
                raise CodeSentinelError("Unexpected Git grep path output.")
            try:
                path = entry[len(revision_prefix) :].decode("utf-8")
            except UnicodeDecodeError:
                self.gap("PATH_ENCODING", "A Java candidate path is not valid UTF-8.")
                continue
            if path not in self.attempted and self.allowed(path):
                if len(self.attempted) >= MAX_FILES_PER_SIDE:
                    self.gap("FILE_BUDGET", "The Java file budget for this snapshot was reached.")
                    break
                self.read(path)

    def graph(self) -> JavaGraph:
        self.discover(self.roots)
        first = JavaGraph(self.files.values())
        endpoints = dict.fromkeys(path.related for path in first.direct_paths(self.roots))
        count = len(self.files)
        self.discover(endpoints)
        return JavaGraph(self.files.values()) if count != len(self.files) else first

    def collect(
        self,
        path: str,
        change: FileChange,
    ) -> tuple[JavaFile | None, dict[Declaration, list[int]]]:
        mode = change.old_mode if self.side == "base" else change.new_mode
        if not is_java(path):
            return None, {}
        if not self.allowed(path):
            self.gap("EXCLUDED_PATH", "Java path excluded from context collection.", path)
            return None, {}
        if mode == "120000":
            self.gap("SYMLINK", "Symbolic links are not followed for Java source.", path)
            return None, {}
        file = self.read(path)
        if file is None:
            return None, {}
        is_base = self.side == "base"
        line_type = DiffLineType.DELETED if is_base else DiffLineType.ADDED
        anchors = {
            entry.old_line_number if is_base else entry.new_line_number: entry.content
            for hunk in change.hunks
            for entry in hunk.lines
            if entry.line_type == line_type
        }
        coordinates = [
            at
            for at, content in anchors.items()
            if at is not None
            and 1 <= at <= len(file.lines)
            and file.lines[at - 1].removesuffix(b"\r") == content.encode("utf-8")
        ]
        if len(coordinates) != len(anchors):
            self.gap("DIFF_MISMATCH", "Changed lines did not match the Git snapshot.", path)
        self.changed_lines[path] = sorted(coordinates)
        roots = file.touched(set(coordinates))
        if any(
            node.type in {"package_declaration", "import_declaration"}
            and any(node.start_point.row < at <= node.end_point.row + 1 for at in coordinates)
            for node in file.tree.root_node.named_children
        ):
            for declaration in file.declarations:
                if declaration.owner is None:
                    roots.setdefault(declaration, [])
        return file, roots


def excluded(path: str, exclusions: ExclusionSettings) -> bool:
    parts = {part.lower() for part in PurePosixPath(path).parts}
    return (
        exclusions.is_excluded(path)
        or bool(parts & RiskAssessor.SECRET_PATH_TERMS)
        or path.lower().endswith(RiskAssessor.SECRET_FILENAME_SUFFIXES)
    )


def is_java(path: str) -> bool:
    return PurePosixPath(path).suffix == ".java"


def path_on_side(change: FileChange, side: Side) -> str | None:
    if side == "base":
        if change.status in {FileChangeStatus.ADDED, FileChangeStatus.COPIED}:
            return None
        return change.old_path or change.path
    return None if change.status == FileChangeStatus.DELETED else change.path


def add_counterparts(
    roots: dict[Declaration, list[int]],
    other_file: JavaFile | None,
    other_roots: dict[Declaration, list[int]],
) -> None:
    if other_file:
        names = {item.display_name for item in roots}
        for item in other_file.declarations:
            if item.display_name in names:
                other_roots.setdefault(item, [])
