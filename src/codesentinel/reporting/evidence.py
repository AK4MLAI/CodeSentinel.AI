import json
from collections.abc import Iterable, Iterator
from itertools import zip_longest

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.context_resolver.models import (
    ChangedFile,
    ContextReport,
    DependencyPath,
    Relationship,
)

EvidenceItem = tuple[str, str, dict[str, object]]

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
    path_items = (("dependency_paths", path.id, _path_item(path)) for path in paths)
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
