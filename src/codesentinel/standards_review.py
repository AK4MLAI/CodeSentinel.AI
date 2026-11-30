from collections import defaultdict
from collections.abc import Callable, Iterator
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator

from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis
from codesentinel.context_resolver.models import ContextGap, ContextReport, Side
from codesentinel.core.exceptions import CodeSentinelError
from codesentinel.reporting.anchored_review import (
    HUNK_INSTRUCTIONS,
    HunkFinding,
    HunkObservation,
    HunkObservations,
    HunkReviewReport,
    review_hunks,
)
from codesentinel.reporting.evidence import EvidenceItem, HunkEvidence, secret_path, sensitive_text

PROMPT = """Review changed code for project standards and consistency, not functional correctness.
Compare numbered base and target excerpts. Check naming, formatting, organization, Java access
modifiers and class structure; reuse of project utilities and abstractions; signatures, DTOs,
interfaces and REST naming; required docs and inaccurate or redundant comments; Spring stereotypes,
injection, beans, properties, and layer conventions; duplication, complexity and configuration
or dependency declaration conventions.

Name the applicable standard in standard and say how the code differs in explanation. Choose:
- documented_rule: cite an applicable guidelines ID.
- repository_pattern: cite source snippets from at least two distinct established peer files.
  A dependency path or a lone example does not establish a convention.
- comment_mismatch: cite the primary hunk and show how a comment contradicts evidenced behavior.
  Do not report missing or redundant comments without an agreed rule or established pattern.
Do not invent rules, infer mandatory defaults from general Java or Spring advice, or claim
build tools were run. Suggest a compliant alternative and a way to verify it.
Do not repeat a supplied check diagnostic. If it overlaps the same target line, report it only
when you add useful project context, cite that diagnostic and independent standards evidence,
and explain your addition in additional_context. Set additional_context to null otherwise.
Include all standard_evidence_ids in evidence_ids, alongside the primary hunk ID.
If there is no supported standards inconsistency, return no findings. A missing convention
is a limitation only when it blocks assessment of a specific change.
""" + HUNK_INSTRUCTIONS.replace(
    "No style-only findings.",
    "Report style issues only when backed by a project convention.",
)


class StandardsCategory(StrEnum):
    CODING_CONVENTIONS = "coding_conventions"
    PROJECT_PATTERNS = "project_patterns"
    API_CONVENTIONS = "api_conventions"
    DOCUMENTATION = "documentation"
    JAVA_SPRING = "java_spring"
    MAINTAINABILITY = "maintainability"
    DEPENDENCY_CONFIGURATION = "dependency_configuration"


class Basis(StrEnum):
    DOCUMENTED_RULE = "documented_rule"
    REPOSITORY_PATTERN = "repository_pattern"
    COMMENT_MISMATCH = "comment_mismatch"


class Guideline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=240)
    rule: str = Field(min_length=1, max_length=600)
    paths: list[str] = Field(default_factory=lambda: ["*"], min_length=1, max_length=12)


class ProjectGuidelines(BaseModel):
    model_config = ConfigDict(extra="forbid")

    guidelines: list[Guideline] = Field(max_length=100)


class Diagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=80)
    rule: str = Field(min_length=1, max_length=160)
    path: str = Field(min_length=1, max_length=500)
    line: int = Field(strict=True, gt=0)
    message: str = Field(min_length=1, max_length=600)

    @field_validator("path")
    @classmethod
    def relative_path(cls, value: str) -> str:
        normalized = value.replace("\\", "/")
        path = PurePosixPath(normalized)
        if not path.parts or path.is_absolute() or ":" in path.parts[0] or ".." in path.parts:
            raise ValueError("use a repository-relative path")
        return path.as_posix()


class AutomatedChecks(BaseModel):
    model_config = ConfigDict(extra="forbid")

    commit: str
    diagnostics: list[Diagnostic] = Field(max_length=10_000)


class _StandardDetails(BaseModel):
    basis: Basis
    standard: str = Field(min_length=1, max_length=400)
    standard_evidence_ids: list[str] = Field(min_length=1, max_length=4)
    additional_context: str | None = Field(min_length=1, max_length=400)


class _Observation(HunkObservation[StandardsCategory], _StandardDetails):
    pass


class StandardsFinding(HunkFinding[StandardsCategory], _StandardDetails):
    pass


class StandardsReport(HunkReviewReport[StandardsFinding]):
    guideline_evidence: dict[str, Guideline] = Field(default_factory=dict)
    tool_diagnostics: dict[str, Diagnostic] = Field(default_factory=dict)
    suppressed_duplicates: int = 0


def review_standards(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
    guidelines: ProjectGuidelines | None = None,
    checks: AutomatedChecks | None = None,
) -> StandardsReport:
    report = StandardsReport(
        commit=analysis.target_commit.sha,
        base_commit=analysis.base_commit.sha if analysis.base_commit else None,
    )
    if checks is not None and checks.commit != report.commit:
        raise CodeSentinelError("Automated checks must describe the target commit.")
    rules = {
        f"G{index}": guide
        for index, guide in enumerate(guidelines.guidelines if guidelines else (), 1)
    }
    all_checks: dict[tuple[str, int], dict[str, Diagnostic]] = defaultdict(dict)
    for index, diagnostic in enumerate(checks.diagnostics if checks else (), 1):
        all_checks[diagnostic.path, diagnostic.line][f"T{index}"] = diagnostic
    _validate_safety(rules, all_checks)

    def supplemental(anchor: HunkEvidence, lines: set[tuple[Side, int]]) -> Iterator[EvidenceItem]:
        for side, line in sorted(lines):
            if side == "target":
                for ident, diagnostic in all_checks.get((anchor.path, line), {}).items():
                    report.tool_diagnostics[ident] = diagnostic
                    yield "automated_checks", ident, {"id": ident, **diagnostic.model_dump()}
        for ident, guide in rules.items():
            if any(fnmatchcase(anchor.path, pattern) for pattern in guide.paths):
                report.guideline_evidence[ident] = guide
                yield "guidelines", ident, {"id": ident, **guide.model_dump(exclude={"paths"})}

    review_hunks(
        analysis,
        review,
        context=context,
        report=report,
        observations=HunkObservations[_Observation],
        finding_model=StandardsFinding,
        prompt=PROMPT,
        specialist="standards",
        separate_snapshots=True,
        supplemental=supplemental,
    )
    _validate_standards_findings(report, analysis, rules, all_checks, context)
    if report.reviewed_hunk_ids and report.gaps:
        report.status = "partial"
    return report


def _validate_safety(
    rules: dict[str, Guideline],
    checks: dict[tuple[str, int], dict[str, Diagnostic]],
) -> None:
    if any(
        secret_path(rule.source) or sensitive_text(rule.source + "\n" + rule.rule)
        for rule in rules.values()
    ):
        raise CodeSentinelError("A supplied guideline may contain secret material.")
    if any(
        secret_path(item.path) or sensitive_text("\n".join((item.path, item.rule, item.message)))
        for entries in checks.values()
        for item in entries.values()
    ):
        raise CodeSentinelError("A supplied automated diagnostic may contain secret material.")


def _validate_standards_findings(
    report: StandardsReport,
    analysis: CommitAnalysis,
    rules: dict[str, Guideline],
    checks: dict[tuple[str, int], dict[str, Diagnostic]],
    context: ContextReport | None,
) -> None:
    changed = {path for change in analysis.changes for path in (change.path, change.old_path)}
    established = {
        item.id: item.location.path
        for item in (context.snippets if context else ())
        if item.location.side == "base" or item.location.path not in changed
    }
    accepted = []
    for finding in report.findings:
        refs = set(finding.standard_evidence_ids)
        cited = set(finding.evidence_ids)
        valid = refs <= cited
        if finding.basis == Basis.DOCUMENTED_RULE:
            valid = valid and bool(refs & rules.keys())
        elif finding.basis == Basis.REPOSITORY_PATTERN:
            anchor = report.hunk_evidence[finding.hunk_id]
            peers = {established[ident] for ident in refs & established.keys()}
            valid = valid and len(peers - {anchor.path, anchor.old_path}) >= 2
        else:
            valid = valid and (
                finding.category == StandardsCategory.DOCUMENTATION and finding.hunk_id in refs
            )
        if not valid:
            report.gaps.append(
                ContextGap(
                    code="INVALID_STANDARD_EVIDENCE",
                    path=finding.path,
                    side=finding.side,
                    line=finding.line,
                    message="Finding lacked evidence for its stated standard.",
                )
            )
            continue
        overlaps = checks.get((finding.path, finding.line), {}) if finding.side == "target" else {}
        added = " ".join((finding.additional_context or "").casefold().split())
        if overlaps and not (
            added
            and finding.basis != Basis.COMMENT_MISMATCH
            and cited & overlaps.keys()
            and added
            not in {" ".join(item.message.casefold().split()) for item in overlaps.values()}
        ):
            report.suppressed_duplicates += 1
            continue
        accepted.append(finding)
    report.findings = accepted
