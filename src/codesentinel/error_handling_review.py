from collections.abc import Callable
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis
from codesentinel.context_resolver.models import ContextReport
from codesentinel.reporting.anchored_review import (
    HUNK_INSTRUCTIONS,
    HunkFinding,
    HunkObservation,
    HunkObservations,
    HunkReviewReport,
    review_hunks,
)

PROMPT = (
    """Review only changed error-handling behavior, not general correctness.
Compare the numbered base (old) and target (new) excerpts separately.
Inspect try/catch, throw/throws, callbacks and failure branches for misplaced catches,
ignored or logged-only exceptions, and failures converted to normal returns or success.
Check propagation, wrapping with the original cause, translation at the right boundary,
and error response codes, messages and values against the evidenced contract.
Check resource release on failure, including finally and scoped resources; verify rollback,
commit ordering and failure-state recording after partial updates. Check retryability,
attempt limits, stop-on-success and what happens when recovery is exhausted.
Check diagnostic context, missing or duplicate logs, and exposure of sensitive data in logs.
Never quote a sensitive value. Use supplied callers, callees, interfaces and API excerpts
to assess error contracts. A relationship alone does not establish a contract.
Use supplied tests as evidence of specific failure paths or expected behavior. Missing tests
are not a defect on their own. If a concrete, evidenced risk is untested in the supplied
evidence, suggest a targeted test in verification; do not claim no such test exists.
For each finding give the triggering failure, why the changed code mishandles it, the likely
impact, severity, confidence, a recommended fix and a verification scenario.
Use high confidence for directly visible failures and medium only for supported consequences
that depend on a stated condition. If a material fact is missing, use limitation instead of
speculating. Do not claim to have reproduced defects or run tests.

Scope gate: identify an actual error trigger (for example a thrown exception, failed status,
timeout, rejected operation, or rollback) and how this change affects the response to it.
If there is no evidence of a changed failure path or error contract, return exactly
{"findings":[],"limitation":null}. Normal display text, success-path data, and unrelated
business logic are not error-handling changes. Do not invent an error trigger for them.
"""
    + HUNK_INSTRUCTIONS
)


class ErrorHandlingCategory(StrEnum):
    EXCEPTION_HANDLING = "exception_handling"
    SWALLOWED_FAILURE = "swallowed_failure"
    EXCEPTION_PROPAGATION = "exception_propagation"
    ERROR_RESPONSE = "error_response"
    RESOURCE_CLEANUP = "resource_cleanup"
    RETRY_RECOVERY = "retry_recovery"
    TRANSACTION_STATE = "transaction_state"
    LOGGING_DIAGNOSTICS = "logging_diagnostics"
    ERROR_CONTRACT = "error_contract"


class _FailureDetails(BaseModel):
    failure_scenario: str = Field(min_length=1, max_length=400)
    likely_impact: str = Field(min_length=1, max_length=400)
    severity: Literal["low", "medium", "high", "critical"]
    confidence: Literal["medium", "high"]


class _Observation(HunkObservation[ErrorHandlingCategory], _FailureDetails):
    pass


class ErrorHandlingFinding(HunkFinding[ErrorHandlingCategory], _FailureDetails):
    pass


ErrorHandlingReport = HunkReviewReport[ErrorHandlingFinding]


def review_error_handling(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
) -> ErrorHandlingReport:
    return review_hunks(
        analysis,
        review,
        context=context,
        report=ErrorHandlingReport(
            commit=analysis.target_commit.sha,
            base_commit=analysis.base_commit.sha if analysis.base_commit else None,
        ),
        observations=HunkObservations[_Observation],
        finding_model=ErrorHandlingFinding,
        prompt=PROMPT,
        specialist="error_handling",
        separate_snapshots=True,
        prioritize_tests=True,
    )
