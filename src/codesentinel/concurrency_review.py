from collections.abc import Callable
from enum import StrEnum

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
    """Review one changed hunk for concurrency regressions. Base is the old code excerpt.
Target is the new code excerpt. The excerpts are numbered, not cumulative. Compare executions
of each version separately. If two operations are reordered, describe the new order and what
can go wrong between them. Prefer a specific category such as Kafka processing for offset
handling and optimistic locking for version predicates over a generic race condition.
Check race conditions and thread safety: check-then-act, visibility and shared mutable state.
Check locks for scope, acquisition order, release and deadlocks. For distributed concurrency,
consider leases, expiry and stale owners; a local lock does not coordinate across instances.
Check transaction boundaries, atomicity and rollback. For database isolation, name the anomaly
and only infer isolation levels when evidenced. For optimistic locking, check version predicates,
conflict handling and whether zero affected rows are mistaken for success.
Check idempotency and duplicate processing: consider overlapping attempts, retries and failure
between a side effect and its deduplication marker. For Kafka processing, check offset commit or
ack order, redelivery, rebalance and per-partition ordering. Read target lines in ascending order:
committing the offset before the durable effect risks skipped work on failure; applying the
effect before committing risks duplicate work on redelivery unless it is idempotent.
Do not assume exactly-once behavior for side effects outside the Kafka transaction.
In each explanation, identify the shared state and a concrete interleaving, retry, or failure
window, plus the resulting observable outcome. Do not infer deployment topology, configuration,
or guarantees missing from the evidence. A call graph is not proof of parallel execution.
Recommend a fix that preserves consistency and a deterministic verification scenario, such as
controlled overlap, redelivery, or a transaction conflict. Do not claim tests were run.
"""
    + HUNK_INSTRUCTIONS
)


class ConcurrencyCategory(StrEnum):
    RACE_CONDITIONS = "race_conditions"
    TRANSACTIONS = "transactions"
    LOCKING = "locking"
    THREAD_SAFETY = "thread_safety"
    IDEMPOTENCY = "idempotency"
    DUPLICATE_PROCESSING = "duplicate_processing"
    OPTIMISTIC_LOCKING = "optimistic_locking"
    DISTRIBUTED_CONCURRENCY = "distributed_concurrency"
    KAFKA_PROCESSING = "kafka_processing"
    DATABASE_ISOLATION = "database_isolation"


ConcurrencyFinding = HunkFinding[ConcurrencyCategory]
ConcurrencyReport = HunkReviewReport[ConcurrencyFinding]


def review_concurrency(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
) -> ConcurrencyReport:
    return review_hunks(
        analysis,
        review,
        context=context,
        report=ConcurrencyReport(
            commit=analysis.target_commit.sha,
            base_commit=analysis.base_commit.sha if analysis.base_commit else None,
        ),
        observations=HunkObservations[HunkObservation[ConcurrencyCategory]],
        finding_model=ConcurrencyFinding,
        prompt=PROMPT,
        specialist="concurrency",
        separate_snapshots=True,
    )
