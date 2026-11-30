import json
import re
from collections.abc import Iterable, Iterator
from itertools import zip_longest
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.models.diff_hunk import DiffHunk
from codesentinel.commit_analyzer.models.file_change import FileChange
from codesentinel.context_resolver.models import (
    ChangedFile,
    ContextReport,
    DependencyPath,
    Relationship,
)

EvidenceItem = tuple[str, str, dict[str, object]]
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")

_BEHAVIOR_LINKS = {
    Relationship.CALLS,
    Relationship.EXTENDS,
    Relationship.IMPLEMENTS,
    Relationship.IMPLEMENTS_METHOD,
    Relationship.OVERRIDES,
}


class EvidenceFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=120)
    explanation: str = Field(min_length=1, max_length=500)
    recommendation: str = Field(min_length=1, max_length=400)
    evidence_ids: list[str] = Field(min_length=1, max_length=6)


class HunkEvidence(BaseModel):
    path: str
    old_path: str | None
    header: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int

    @classmethod
    def from_diff(cls, change: FileChange, hunk: DiffHunk) -> "HunkEvidence":
        return cls(
            path=change.path,
            old_path=change.old_path,
            header=hunk.header,
            old_start=hunk.old_start,
            old_count=hunk.old_count,
            new_start=hunk.new_start,
            new_count=hunk.new_count,
        )


def secret_path(path: str) -> bool:
    parsed = PurePosixPath(path.lower())
    return (
        parsed.name == ".env"
        or parsed.name.startswith(".env.")
        or bool(set(parsed.parts) & RiskAssessor.SECRET_PATH_TERMS)
        or parsed.suffix in RiskAssessor.SECRET_FILENAME_SUFFIXES
    )


def sensitive_text(text: str) -> bool:
    return bool(RiskAssessor.SECRET_VALUE_PATTERN.search(text) or _PRIVATE_KEY.search(text))


def _belongs_to(path: DependencyPath, change: ChangedFile) -> bool:
    loc = path.root.location
    expected = (change.old_path or change.path) if loc.side == "base" else change.path
    return loc.path == expected


def _path_item(path: DependencyPath) -> dict[str, object]:
    return {
        "id": path.id,
        "root": path.root.name,
        "related": path.related.name,
        "steps": [
            {
                "source": step.source.name,
                "relationship": step.relationship,
                "target": step.target.name,
                "location": step.evidence.model_dump(),
            }
            for step in path.steps
        ],
    }


def context_evidence(
    context: ContextReport,
    change: ChangedFile,
    *,
    excluded_paths: frozenset[str] = frozenset(),
    prioritize_tests: bool = False,
) -> Iterator[EvidenceItem]:
    paths = sorted(
        (
            path
            for path in (*context.direct_dependencies, *context.indirect_dependencies)
            if _belongs_to(path, change)
            and all(
                location.path not in excluded_paths
                for step in path.steps
                for location in (step.source.location, step.target.location, step.evidence)
            )
        ),
        key=lambda path: (
            prioritize_tests and not path.related.is_test,
            not any(step.relationship in _BEHAVIOR_LINKS for step in path.steps),
            path.root.is_test,
            len(path.steps),
        ),
    )
    path_priority = {path.id: index for index, path in enumerate(paths)}
    snippets = [
        snippet
        for snippet in context.snippets
        if snippet.location.path not in excluded_paths
        and (change.id in snippet.evidence_ids or path_priority.keys() & snippet.evidence_ids)
    ]
    snippets.sort(
        key=lambda snippet: min(
            (path_priority[eid] for eid in snippet.evidence_ids if eid in path_priority),
            default=len(paths),
        )
    )
    path_items = (
        (
            "dependency_paths",
            path.id,
            {
                **_path_item(path),
                **({"related_is_test": path.related.is_test} if prioritize_tests else {}),
            },
        )
        for path in paths
    )
    snippet_items = (
        ("snippets", snippet.id, snippet.model_dump(mode="json", exclude={"evidence_ids"}))
        for snippet in snippets
    )
    for pair in zip_longest(path_items, snippet_items):
        yield from (item for item in pair if item is not None)


def encode_evidence(data: dict[str, object]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def pack_evidence(
    metadata: dict[str, object],
    groups: dict[str, list[dict[str, object]]],
    items: Iterable[EvidenceItem],
    *,
    limit: int,
) -> tuple[str, set[str], bool]:
    data = {**metadata, **groups}
    ids: set[str] = set()
    omitted = False
    for group, evidence_id, item in items:
        groups[group].append(item)
        if len(encode_evidence(data).encode("utf-8")) <= limit:
            ids.add(evidence_id)
        else:
            groups[group].pop()
            omitted = True
    if omitted:
        data["incomplete"] = True
    return encode_evidence(data), ids, omitted
