import re
from collections.abc import Iterator
from itertools import islice, zip_longest

from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.config import ExclusionSettings
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis, RiskLevel
from codesentinel.commit_analyzer.models.file_change import FileChangeStatus
from codesentinel.context_resolver.assessment import Assess, assess_impact
from codesentinel.context_resolver.graph import Path
from codesentinel.context_resolver.java import JavaFile, line
from codesentinel.context_resolver.models import (
    ChangedFile,
    ContextGap,
    ContextReport,
    DependencyPath,
    DependencyStep,
    Snippet,
    Symbol,
)
from codesentinel.context_resolver.repository import (
    Snapshot,
    add_counterparts,
    excluded,
    is_java,
    path_on_side,
)

MAX_PATHS_PER_KIND = 48
MAX_SNIPPETS = 32
MAX_SNIPPET_BYTES = 1_024
_KEY_MATERIAL = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def resolve_context(
    analysis: CommitAnalysis,
    git: GitClient,
    exclusions: ExclusionSettings,
    assess: Assess,
) -> ContextReport:
    report = ContextReport(
        commit=analysis.target_commit.sha,
        base_commit=analysis.base_commit.sha if analysis.base_commit else None,
    )
    report.gaps.extend(
        ContextGap(code=limitation.code, path=path, message=limitation.message)
        for limitation in analysis.limitations
        for path in limitation.affected_paths or [None]
    )
    blocked = {
        path
        for gap in analysis.limitations
        if gap.code == "EXCLUDED_PATHS"
        for path in gap.affected_paths
    }
    for change in analysis.changes:
        paths = {change.path, change.old_path} if change.old_path else {change.path}
        if any(path in blocked or excluded(path, exclusions) for path in paths):
            blocked.update(paths)
    target = Snapshot(git, report.commit, "target", exclusions, report.gaps, blocked)
    base = (
        Snapshot(git, report.base_commit, "base", exclusions, report.gaps, blocked)
        if report.base_commit
        else None
    )
    snapshots = [target, base] if base else [target]
    by_path = {
        entry.path: [item.category for item in entry.classifications]
        for entry in analysis.file_change_classifications
    }
    logging_only = (
        bool(analysis.changes)
        and not report.gaps
        and not (
            analysis.risk_assessment and analysis.risk_assessment.overall_level != RiskLevel.LOW
        )
    )
    changed_anchors: list[Iterator[tuple[JavaFile, int, str]]] = []
    for number, change in enumerate(analysis.changes, 1):
        if change.path in blocked or change.old_path in blocked:
            report.gaps.append(
                ContextGap(
                    code="EXCLUDED_PATH",
                    path=change.path,
                    message="Changed path or its origin was excluded from context collection.",
                )
            )
            logging_only = False
            continue
        record = ChangedFile(
            id=f"C{number}",
            path=change.path,
            old_path=change.old_path,
            status=change.status,
            categories=by_path.get(change.path, []),
        )
        report.changes.append(record)
        old_name, new_name = path_on_side(change, "base"), path_on_side(change, "target")
        java = any(is_java(path) for path in (old_name, new_name) if path)
        if (
            not java
            or change.is_binary
            or change.is_submodule
            or not change.hunks
            or change.diff_truncated
        ):
            report.gaps.append(
                ContextGap(
                    code="SOURCE_UNSUPPORTED" if not java else "NO_TEXT_DIFF",
                    path=change.path,
                    message=(
                        "Structural resolution currently supports Java source only."
                        if not java
                        else "No complete Java line diff is available."
                    ),
                )
            )
            logging_only = False
            continue
        # A cross-language rename can only be resolved on its Java side.
        if any(not is_java(path) for path in (old_name, new_name) if path):
            report.gaps.append(
                ContextGap(
                    code="SOURCE_UNSUPPORTED",
                    path=change.path,
                    message="One side is not Java and was not structurally resolved.",
                )
            )
        new_file, new_roots = target.collect(new_name, change) if new_name else (None, {})
        old_file, old_roots = base.collect(old_name, change) if base and old_name else (None, {})
        if old_name and not base:
            report.gaps.append(
                ContextGap(
                    code="BASE_UNAVAILABLE",
                    path=old_name,
                    message="No base snapshot was supplied.",
                )
            )
        add_counterparts(new_roots, old_file, old_roots)
        add_counterparts(old_roots, new_file, new_roots)
        target.add_roots(new_roots)
        if base:
            base.add_roots(old_roots)
        record.changed_symbols = [
            item.symbol()
            for item in [*new_roots, *old_roots]
            if item in target.roots or (base is not None and item in base.roots)
        ]
        if logging_only:
            logging_only = bool(
                new_file
                and old_file
                and change.status == FileChangeStatus.MODIFIED
                and change.old_mode == change.new_mode
                and not report.gaps
                and _only_log_messages(old_file, new_file)
            )
        if new_file:
            changed_anchors.append(_change_anchors(target, new_file, record.id))
        if old_file and base:
            changed_anchors.append(_change_anchors(base, old_file, record.id))

    dependencies = _dependencies(report, snapshots)
    anchors = (
        anchor for group in zip_longest(*changed_anchors) for anchor in group if anchor is not None
    )
    _collect_snippets(report, anchors, dependencies)
    assess_impact(report, analysis, logging_only, assess)
    if report.gaps:
        report.status = (
            "partial" if report.model_status == "complete" or report.snippets else "failed"
        )
    elif report.changes:
        report.status = "complete" if report.model_status == "complete" else "failed"
    return report


def _only_log_messages(before: JavaFile, after: JavaFile) -> bool:
    old, normalized_old = before.logging_tokens()
    new, normalized_new = after.logging_tokens()
    return old != new and normalized_old == normalized_new


def _change_anchors(
    snapshot: Snapshot,
    file: JavaFile,
    evidence_id: str,
) -> Iterator[tuple[JavaFile, int, str]]:
    for at in snapshot.changed_lines.get(file.path, []):
        yield file, at, evidence_id
    for item, lines in snapshot.roots.items():
        if item.file is file and not lines:
            yield file, line(item.node), evidence_id


def _dependencies(report: ContextReport, snapshots: list[Snapshot]) -> list[tuple[str, Path]]:
    graphs = [(snapshot, snapshot.graph()) for snapshot in snapshots if snapshot.roots]
    for snapshot, graph in graphs:
        affected = set(snapshot.roots) | {
            path.related for path in graph.direct_paths(snapshot.roots)
        }
        for (caller, at), candidates in graph.ambiguous.items():
            if caller in affected or affected & candidates:
                snapshot.gap(
                    "AMBIGUOUS_METHOD_TARGET",
                    "Multiple Java methods match this call or reference.",
                    caller.file.path,
                    at,
                )
    direct = [graph.direct_paths(snapshot.roots) for snapshot, graph in graphs]
    indirect = [graph.indirect_paths(snapshot.roots) for snapshot, graph in graphs]
    tests: dict[tuple[str, str, int, str], Symbol] = {}
    items = []
    for label, sources, output in (
        ("direct", direct, report.direct_dependencies),
        ("indirect", indirect, report.indirect_dependencies),
    ):
        paths = (path for group in zip_longest(*sources) for path in group if path is not None)
        for count, path in enumerate(islice(paths, MAX_PATHS_PER_KIND + 1), 1):
            if count > MAX_PATHS_PER_KIND:
                report.gaps.append(
                    ContextGap(
                        code="DEPENDENCY_BUDGET",
                        message=f"The {label} dependency path limit was reached.",
                    )
                )
                break
            ident = f"{label[0].upper()}{count}"
            root, related = path.root.symbol(), path.related.symbol()
            output.append(
                DependencyPath(
                    id=ident,
                    root=root,
                    related=related,
                    steps=[
                        DependencyStep(
                            source=edge.source.symbol(),
                            relationship=edge.relationship,
                            target=edge.target.symbol(),
                            evidence=edge.source.file.location(edge.line),
                        )
                        for edge in path.edges
                    ],
                )
            )
            items.append((ident, path))
            for symbol in (root, related):
                if symbol.is_test:
                    loc = symbol.location
                    tests.setdefault((loc.side, loc.path, loc.line, symbol.name), symbol)
    for change in report.changes:
        for symbol in change.changed_symbols:
            if symbol.is_test:
                loc = symbol.location
                tests.setdefault((loc.side, loc.path, loc.line, symbol.name), symbol)
    report.related_tests = list(tests.values())
    return items


def _dependency_anchors(
    dependencies: list[tuple[str, Path]],
) -> Iterator[tuple[JavaFile, int, str]]:
    for ident, path in dependencies:
        for edge in path.edges:
            yield edge.source.file, edge.line, ident
        yield path.related.file, line(path.related.node), ident


def _collect_snippets(
    report: ContextReport,
    changed: Iterator[tuple[JavaFile, int, str]],
    dependencies: list[tuple[str, Path]],
) -> None:
    by_file: dict[JavaFile, list[Snippet]] = {}
    omitted: set[tuple[str, str]] = set()
    for anchors in (changed, _dependency_anchors(dependencies)):
        for file, at, evidence_id in anchors:
            excerpts = by_file.setdefault(file, [])
            existing = next((s for s in excerpts if s.location.line <= at <= s.end_line), None)
            if existing:
                if evidence_id not in existing.evidence_ids:
                    existing.evidence_ids.append(evidence_id)
                continue
            if len(report.snippets) >= MAX_SNIPPETS:
                if not any(gap.code == "SNIPPET_BUDGET" for gap in report.gaps):
                    report.gaps.append(
                        ContextGap(
                            code="SNIPPET_BUDGET",
                            message="Not all anchors fit the snippet count limit.",
                        )
                    )
                continue
            first, last = max(1, at - 1), min(len(file.lines), at + 2)
            source = b"\n".join(file.lines[first - 1 : last])
            if len(source) > MAX_SNIPPET_BYTES:
                first = last = at
                source = file.lines[at - 1]
            code, reason = None, None
            excerpt = source.decode("utf-8")
            if len(source) > MAX_SNIPPET_BYTES:
                code, reason = "SNIPPET_SIZE", "A source line exceeded the snippet size limit."
            elif RiskAssessor.SECRET_VALUE_PATTERN.search(excerpt) or _KEY_MATERIAL.search(excerpt):
                code, reason = "SENSITIVE_SNIPPET", "An excerpt with possible secrets was omitted."
            if code and reason:
                if (code, file.path) not in omitted:
                    omitted.add((code, file.path))
                    report.gaps.append(
                        ContextGap(
                            code=code,
                            message=reason,
                            path=file.path,
                            side=file.side,
                        )
                    )
                continue
            snippet = Snippet(
                id=f"S{len(report.snippets) + 1}",
                location=file.location(first),
                end_line=last,
                source=excerpt,
                evidence_ids=[evidence_id],
            )
            excerpts.append(snippet)
            report.snippets.append(snippet)
