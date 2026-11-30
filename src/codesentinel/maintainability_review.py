from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis
from codesentinel.commit_analyzer.models.diff_hunk import DiffLineType
from codesentinel.context_resolver.models import ContextGap, ContextReport, Side
from codesentinel.reporting.anchored_review import (
    HUNK_INSTRUCTIONS,
    HunkFinding,
    HunkObservation,
    HunkObservations,
    HunkReviewReport,
    review_hunks,
)
from codesentinel.reporting.evidence import EvidenceItem, HunkEvidence, secret_path, sensitive_text

PROMPT = """Review maintainability regressions, not functional correctness, security, or style.
Compare the numbered base (old) and target (new) excerpts separately.
Look for unnecessary control-flow or abstraction complexity; duplicated business rules;
unrelated responsibilities or business logic in a layer that otherwise delegates it;
coupling that forces coordinated changes; needless extension points or rigid abstractions;
hard-to-follow logic; dependencies on global state or infrastructure that hinder isolated tests;
and brittle assumptions, scattered constants, or architectural drift.

Each finding must name a concrete maintenance task (such as changing a rule, replacing a
collaborator, or testing the change in isolation). Explain the extra work, coordination,
or risk the new code creates for that task. New functionality alone is not a regression.
Recommend the smallest useful improvement that preserves the intended behavior, and how
to verify it. Distinguish what the primary hunk shows from what depends on other files.
If a repository claim needs a supporting excerpt that was not supplied, use limitation.
Anchor to a changed line in the primary hunk, not a line in a comparison excerpt. The runner
records the primary hunk ID from the selected line. Put only supporting excerpt or dependency
IDs in evidence_ids, copying them exactly; use [] if the finding needs no additional evidence.

CACRA paths show relationships, not that those relationships are new. Claims of drift from
the existing architecture need source evidence of an established pattern in another file.
Similar excerpts are exact textual matches from visible target diff lines, not proof of
equivalent behavior, inappropriate duplication, or a required shared implementation.
For duplication, explain the shared rule and why it must stay in sync; respect intentional
independence. Do not assume a reusable utility exists without evidence.
Use duplication rather than unnecessary_complexity when the concrete cost is keeping the
same rule in sync across locations. Prefer the most specific supported category.
Do not flag size, missing tests, formatting, ordinary naming, or a preference for a design
pattern by itself. A new helper call does not prove needless indirection if its implementation
is unseen. A literal-only display-text change, pure rename or formatting change
with no concrete maintenance cost
should return {"findings":[],"limitation":null}. Do not predict unsupported future needs.
""" + HUNK_INSTRUCTIONS.replace(
    "Cite the primary hunk ID and choose a side and line from",
    "Choose a side and line from",
)


class MaintainabilityCategory(StrEnum):
    UNNECESSARY_COMPLEXITY = "unnecessary_complexity"
    DUPLICATION = "duplication"
    SEPARATION_OF_RESPONSIBILITIES = "separation_of_responsibilities"
    COUPLING = "coupling"
    ABSTRACTION_EXTENSIBILITY = "abstraction_extensibility"
    READABILITY = "readability"
    TESTABILITY = "testability"
    FRAGILITY = "fragility"
    ARCHITECTURAL_CONSISTENCY = "architectural_consistency"


class _MaintenanceDetails(BaseModel):
    change_scenario: str = Field(min_length=1, max_length=400)
    maintenance_cost: str = Field(min_length=1, max_length=400)


class _Observation(HunkObservation[MaintainabilityCategory], _MaintenanceDetails):
    evidence_ids: list[str] = Field(max_length=5)


class MaintainabilityFinding(HunkFinding[MaintainabilityCategory], _MaintenanceDetails):
    scope: Literal["hunk", "repository"] = "hunk"


class SimilarExcerpt(BaseModel):
    path: str
    line: int
    end_line: int


class MaintainabilityReport(HunkReviewReport[MaintainabilityFinding]):
    similar_evidence: dict[str, SimilarExcerpt] = Field(default_factory=dict)


_HunkKey = tuple[str, int, int]
_Pair = tuple[str, str]
_MAX_SIMILAR_EXCERPTS = 3


@dataclass(frozen=True)
class _Match:
    key: _HunkKey
    id: str
    excerpt: SimilarExcerpt


def _match_index(
    analysis: CommitAnalysis,
) -> tuple[dict[_Pair, list[_Match]], dict[_HunkKey, dict[_Pair, None]]]:
    matches: dict[_Pair, list[_Match]] = defaultdict(list)
    introduced: dict[_HunkKey, dict[_Pair, None]] = defaultdict(dict)
    excluded = {
        path
        for gap in analysis.limitations
        if gap.code == "EXCLUDED_PATHS"
        for path in gap.affected_paths
    }
    for file_index, change in enumerate(analysis.changes, 1):
        names = {change.path, change.old_path or change.path}
        if (
            names & excluded
            or any(map(secret_path, names))
            or all(PurePosixPath(name).suffix.lower() in {".md", ".rst", ".adoc"} for name in names)
            or change.is_binary
            or change.is_submodule
            or change.diff_truncated
            or "120000" in {change.old_mode, change.new_mode}
        ):
            continue
        for hunk_index, hunk in enumerate(change.hunks, 1):
            if any(sensitive_text(line.content) for line in hunk.lines):
                continue
            key = (change.path, hunk.old_start, hunk.new_start)
            target = [line for line in hunk.lines if line.new_line_number is not None]
            for left, right in zip(target, target[1:], strict=False):
                first, last = left.new_line_number, right.new_line_number
                pair = (left.content.strip(), right.content.strip())
                if (
                    first is None
                    or last is None
                    or last != first + 1
                    or not all(_statement(line) for line in pair)
                ):
                    continue
                group = matches[pair]
                if len(group) < _MAX_SIMILAR_EXCERPTS + 1 and not any(
                    item.key == key for item in group
                ):
                    group.append(
                        _Match(
                            key,
                            f"M{file_index}.{hunk_index}.{first}",
                            SimilarExcerpt(path=change.path, line=first, end_line=last),
                        )
                    )
                if DiffLineType.ADDED in {left.line_type, right.line_type}:
                    introduced[key][pair] = None
    return matches, introduced


def _statement(line: str) -> bool:
    return (
        12 <= len(line) <= 200
        and any(marker in line for marker in ("(", "="))
        and not line.startswith(("#", "//", "/*", "*", "@", "import ", "package ", "from "))
    )


def review_maintainability(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
) -> MaintainabilityReport:
    report = MaintainabilityReport(
        commit=analysis.target_commit.sha,
        base_commit=analysis.base_commit.sha if analysis.base_commit else None,
    )
    matches, introduced = _match_index(analysis)

    def supplemental(anchor: HunkEvidence, _lines: set[tuple[Side, int]]) -> Iterator[EvidenceItem]:
        key = (anchor.path, anchor.old_start, anchor.new_start)
        seen: set[_HunkKey] = set()
        for pair in introduced.get(key, {}):
            for match in matches[pair]:
                if match.key == key or match.key in seen:
                    continue
                seen.add(match.key)
                report.similar_evidence[match.id] = match.excerpt
                yield (
                    "similar_excerpts",
                    match.id,
                    {
                        "id": match.id,
                        **match.excerpt.model_dump(),
                        "lines": list(pair),
                    },
                )
                if len(seen) == _MAX_SIMILAR_EXCERPTS:
                    return

    review_hunks(
        analysis,
        review,
        context=context,
        report=report,
        observations=HunkObservations[_Observation],
        finding_model=MaintainabilityFinding,
        prompt=PROMPT,
        specialist="maintainability",
        separate_snapshots=True,
        require_primary_citation=False,
        supplemental=supplemental,
    )
    _validate_scope(report, analysis, context)
    return report


def _validate_scope(
    report: MaintainabilityReport,
    analysis: CommitAnalysis,
    context: ContextReport | None,
) -> None:
    changed = {path for change in analysis.changes for path in (change.path, change.old_path)}
    established = {
        snippet.id: snippet.location.path
        for snippet in (context.snippets if context else ())
        if snippet.location.side == "base" or snippet.location.path not in changed
    }
    accepted = []
    for finding in report.findings:
        refs = set(finding.evidence_ids) - {finding.hunk_id}
        valid = True
        if finding.category == MaintainabilityCategory.ARCHITECTURAL_CONSISTENCY:
            anchor = report.hunk_evidence[finding.hunk_id]
            valid = any(
                ident in established and established[ident] not in {anchor.path, anchor.old_path}
                for ident in refs
            )
        if valid:
            if refs:
                finding.scope = "repository"
            accepted.append(finding)
        else:
            report.gaps.append(
                ContextGap(
                    code="INVALID_MAINTAINABILITY_EVIDENCE",
                    path=finding.path,
                    side=finding.side,
                    line=finding.line,
                    message="Finding lacked evidence for its repository claim.",
                )
            )
    report.findings = accepted
    if report.reviewed_hunk_ids and report.gaps:
        report.status = "partial"
