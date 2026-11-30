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
from codesentinel.reporting.anchored_review import MAX_BATCH_BYTES as MAX_BATCH_BYTES
from codesentinel.reporting.anchored_review import MAX_BATCHES as MAX_BATCHES

PROMPT = (
    """Review one changed hunk for performance regressions. Each diff row is
[marker, base line, target line, source]; plus is added, minus is deleted, and a space
is unchanged. CACRA paths are not proof
that call frequency, runtime dispatch, or execution plans changed.
Check algorithmic complexity; query count and query cost; allocation and retained memory;
unbounded collection growth or materialization; network round trips and retries; blocking I/O
or waits on latency-sensitive threads; thread pool sizing, queues and backpressure; Kafka
throughput (batching, synchronous sends or commits, poll work, partition parallelism and lag).
Compare base and target under the same plausible workload. Explain the changed cost and when
it matters. Do not invent traffic, row counts, query plans, latency, throughput or profiles.
For complexity claims, count actual work in each version. A formula containing n squared
does not itself perform n squared iterations. If the order of growth is unclear, describe
the additional work without guessing Big O.
Choose the most specific category, such as kafka_throughput for Kafka producer or consumer
settings rather than network_calls. Do not infer extra retries solely from smaller batches.
Recommend a proportionate fix and a metric or benchmark to validate the expected improvement.
Kafka tuning must preserve any evidenced ordering, durability and delivery guarantees.
No speculative optimizations.
"""
    + HUNK_INSTRUCTIONS
)


class PerformanceCategory(StrEnum):
    ALGORITHMIC_COMPLEXITY = "algorithmic_complexity"
    DATABASE_QUERIES = "database_queries"
    MEMORY = "memory"
    LARGE_COLLECTIONS = "large_collections"
    NETWORK_CALLS = "network_calls"
    BLOCKING_OPERATIONS = "blocking_operations"
    THREAD_POOLS = "thread_pools"
    KAFKA_THROUGHPUT = "kafka_throughput"


PerformanceFinding = HunkFinding[PerformanceCategory]
PerformanceReport = HunkReviewReport[PerformanceFinding]


def review_performance(
    analysis: CommitAnalysis,
    review: Callable[[str, str, dict[str, object]], str],
    *,
    context: ContextReport | None = None,
) -> PerformanceReport:
    return review_hunks(
        analysis,
        review,
        context=context,
        report=PerformanceReport(
            commit=analysis.target_commit.sha,
            base_commit=analysis.base_commit.sha if analysis.base_commit else None,
        ),
        observations=HunkObservations[HunkObservation[PerformanceCategory]],
        finding_model=PerformanceFinding,
        prompt=PROMPT,
        specialist="performance",
    )
