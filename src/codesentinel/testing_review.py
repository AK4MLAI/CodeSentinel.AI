from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from itertools import islice
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from codesentinel.commit_analyzer.models.commit_analysis import ChangeCategory, CommitAnalysis
from codesentinel.commit_analyzer.models.diff_hunk import DiffHunk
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

PROMPT = """Review how the changed behavior is verified by tests, not general code correctness.
Compare numbered base and target excerpts. Check unit and integration coverage, negative
paths, exact boundaries, regression tests, deterministic concurrency tests, and database
tests for real constraints, transactions, rollback, or persistence where relevant.
Review assertions, not just test names, mocks, or line coverage. A test that invokes a method
without asserting the changed outcome does not establish that behavior. Match the test level
to the risk; do not require a database or integration test for an isolated pure calculation.
For each finding describe a concrete setup/input, expected result and the regression it catches.
Derive expected outcomes from the target behavior or an evidenced requirement. Do not copy
an expected value from a removed base assertion if the target behavior changed. If test
source shows a lost assertion but its new expected value is not available, say so explicitly.
Use synchronization or controlled interleaving for race tests instead of arbitrary sleeps.

Use kind=test_regression only when the primary hunk is a changed test and shows a removed,
weakened, or incorrect assertion or setup. Do not duplicate that finding on a production hunk. Use
kind=coverage_suggestion for a meaningful changed behavior whose specific case is not
demonstrated by supplied evidence. Say what is missing from this evidence, not that no such
test exists in the repository. Related test paths and filename matches are hints, not proof.
Do not flag missing tests alone, speculate about runtime outcomes, or claim tests were run.
If there is no concrete scenario to improve, return no findings. Use limitation if missing
evidence prevents checking a specific assertion or contract.

Anchor to a changed line in the primary hunk. The runner records that hunk ID. In
evidence_ids list only copied supporting IDs, or [] if no other evidence is needed.
""" + HUNK_INSTRUCTIONS.replace(
    "Cite the primary hunk ID and choose a side and line from",
    "Choose a side and line from",
)


class TestingCategory(StrEnum):
    UNIT_TESTS = "unit_tests"
    INTEGRATION_TESTS = "integration_tests"
    NEGATIVE_CASES = "negative_cases"
    BOUNDARY_CONDITIONS = "boundary_conditions"
    REGRESSION_TESTS = "regression_tests"
    CONCURRENCY_TESTS = "concurrency_tests"
    DATABASE_TESTS = "database_tests"


class _TestingDetails(BaseModel):
    kind: Literal["test_regression", "coverage_suggestion"]
    scenario: str = Field(min_length=1, max_length=400)
    expected_result: str = Field(min_length=1, max_length=400)


class _Observation(HunkObservation[TestingCategory], _TestingDetails):
    evidence_ids: list[str] = Field(max_length=5)


class TestingFinding(HunkFinding[TestingCategory], _TestingDetails):
    pass


class TestingReport(HunkReviewReport[TestingFinding]):
    test_evidence: dict[str, HunkEvidence] = Field(default_factory=dict)
    production_evidence: dict[str, HunkEvidence] = Field(default_factory=dict)


@dataclass(frozen=True)
class _RelatedHunk:
    id: str
    anchor: HunkEvidence
    hunk: DiffHunk

    def item(self, group: str) -> EvidenceItem:
        return (
            group,
            self.id,
            {
                "id": self.id,
                **self.anchor.model_dump(exclude={"header"}, exclude_none=True),
                "lines": [
                    line.model_dump(mode="json", exclude_none=True) for line in self.hunk.lines
                ],
            },
        )


def _test_stem(path: str) -> str | None:
    stem = PurePosixPath(path).stem
    for suffix in (".test", ".spec", "_test", "Tests", "Test", "IT"):
        if stem.endswith(suffix) and len(stem) > len(suffix):
            return stem.removesuffix(suffix).casefold()
    if stem.startswith("test_") and len(stem) > 5:
        return stem.removeprefix("test_").casefold()
    return None


def _test_path(path: str) -> bool:
    directories = {part.casefold() for part in PurePosixPath(path).parts[:-1]}
    return bool(
        directories & {"test", "tests", "__tests__", "integrationtest"}
        or _test_stem(path) is not None
    )


def _related_hunks(
    analysis: CommitAnalysis,
    test_paths: set[str],
) -> tuple[dict[str, list[_RelatedHunk]], dict[str, list[_RelatedHunk]]]:
    excluded = {
        path
        for gap in analysis.limitations
        if gap.code == "EXCLUDED_PATHS"
        for path in gap.affected_paths
    }
    tests: dict[str, list[_RelatedHunk]] = defaultdict(list)
    production: dict[str, list[_RelatedHunk]] = defaultdict(list)
    for file_index, change in enumerate(analysis.changes, 1):
        names = {change.path, change.old_path or change.path}
        if (
            names & excluded
            or any(map(secret_path, names))
            or change.is_binary
            or change.is_submodule
            or change.diff_truncated
            or "120000" in {change.old_mode, change.new_mode}
        ):
            continue
        is_test = bool(names & test_paths)
        keys = (
            {stem for name in names if (stem := _test_stem(name)) is not None}
            if is_test
            else {change.path}
        )
        index, prefix = (tests, "T") if is_test else (production, "P")
        for hunk_index, hunk in enumerate(change.hunks, 1):
            if any(sensitive_text(line.content) for line in hunk.lines):
                continue
            item = _RelatedHunk(
                f"{prefix}{file_index}.{hunk_index}", HunkEvidence.from_diff(change, hunk), hunk
            )
            for key in sorted(keys):
                index[key].append(item)
    return tests, production


def review_testing(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
) -> TestingReport:
    report = TestingReport(
        commit=analysis.target_commit.sha,
        base_commit=analysis.base_commit.sha if analysis.base_commit else None,
    )
    test_paths = {
        item.path
        for item in analysis.file_change_classifications
        if any(role.category == ChangeCategory.TESTS for role in item.classifications)
    } | {
        name
        for change in analysis.changes
        for name in (change.path, change.old_path)
        if name and _test_path(name)
    }
    if context is not None:
        test_paths.update(test.location.path for test in context.related_tests if test.is_test)
    test_hunks, production_hunks = _related_hunks(analysis, test_paths)
    production_by_stem: dict[str, set[str]] = defaultdict(set)
    for change in analysis.changes:
        names = {change.path, change.old_path or change.path}
        if not names & test_paths:
            for name in names:
                production_by_stem[PurePosixPath(name).stem.casefold()].add(change.path)

    def supplemental(anchor: HunkEvidence, _lines: set[tuple[Side, int]]) -> Iterator[EvidenceItem]:
        if {anchor.path, anchor.old_path} & test_paths:
            stems = {
                stem
                for name in (anchor.path, anchor.old_path)
                if name and (stem := _test_stem(name)) is not None
            }
            matches = {path for stem in stems for path in production_by_stem.get(stem, ())}
            if len(matches) == 1:
                [path] = matches
                for item in islice(production_hunks.get(path, ()), 2):
                    report.production_evidence[item.id] = item.anchor
                    yield item.item("related_production_diffs")
            return
        stems = {
            PurePosixPath(name).stem.casefold() for name in (anchor.path, anchor.old_path) if name
        }
        candidates = {
            item.id: item
            for stem in sorted(stems)
            if production_by_stem[stem] == {anchor.path}
            for item in test_hunks.get(stem, ())
        }
        for item in islice(candidates.values(), 2):
            report.test_evidence[item.id] = item.anchor
            yield item.item("related_test_diffs")

    review_hunks(
        analysis,
        review,
        context=context,
        report=report,
        observations=HunkObservations[_Observation],
        finding_model=TestingFinding,
        prompt=PROMPT,
        specialist="testing",
        separate_snapshots=True,
        prioritize_tests=True,
        require_primary_citation=False,
        supplemental=supplemental,
    )
    _validate_test_evidence(report, test_paths)
    return report


def _validate_test_evidence(report: TestingReport, test_paths: set[str]) -> None:
    accepted = []
    for finding in report.findings:
        anchor = report.hunk_evidence[finding.hunk_id]
        if finding.kind == "test_regression" and not {anchor.path, anchor.old_path} & test_paths:
            report.gaps.append(
                ContextGap(
                    code="INVALID_TEST_EVIDENCE",
                    path=finding.path,
                    side=finding.side,
                    line=finding.line,
                    message="A test regression must be anchored to changed test source.",
                )
            )
        else:
            accepted.append(finding)
    report.findings = accepted
    if report.reviewed_hunk_ids and report.gaps:
        report.status = "partial"
