import json
from datetime import UTC, datetime
from difflib import unified_diff

import pytest
from typer.testing import CliRunner

from codesentinel.commit_analyzer.git.diff_collector import DiffCollector
from codesentinel.commit_analyzer.models.commit_analysis import (
    CommitAnalysis,
    ComparisonStrategy,
    RepositoryMetadata,
)
from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus
from codesentinel.context_resolver.models import ChangedFile, ContextReport, Location, Snippet
from codesentinel.main import app


def _named_service():
    path = "src/main/java/OrderService.java"
    diff = "\n".join(
        unified_diff(
            ["class OrderService {", "    void placeOrder() {}", "}"],
            ["class OrderService {", "    void place_order() {}", "}"],
            lineterm="",
        )
    )
    return FileChange(
        path=path,
        status=FileChangeStatus.MODIFIED,
        hunks=DiffCollector.parse_hunks(diff),
        old_content="DO NOT UPLOAD THE BLOB",
        new_content="DO NOT UPLOAD THE BLOB",
    )


def _analysis(change):
    now = datetime.now(UTC)
    target = CommitInfo(
        sha="target",
        short_sha="target",
        author_name="Fixture",
        author_email="fixture@example.test",
        authored_at=now,
        committed_at=now,
        subject="Synthetic",
        message="",
    )
    return CommitAnalysis(
        repository=RepositoryMetadata(root="."),
        comparison_strategy=ComparisonStrategy.FIRST_PARENT,
        target_commit=target,
        base_commit=target.model_copy(update={"sha": "base"}),
        changes=[change],
    )


def _finding(title, *, standards=("G1",), extra=(), basis="documented_rule", context=None):
    return {
        "category": "coding_conventions",
        "title": title,
        "explanation": "The method uses snake case.",
        "recommendation": "Use lower camel case.",
        "verification": "Check the name against the rule.",
        "side": "target",
        "line": 2,
        "basis": basis,
        "standard": "Service methods use lower camel case.",
        "standard_evidence_ids": list(standards),
        "additional_context": context,
        "evidence_ids": ["H1.1", *standards, *extra],
    }


def test_standards_cli_cites_scoped_guideline_and_suppresses_duplicate_check(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    change = _named_service()
    report_file = tmp_path / "input.json"
    report_file.write_text(_analysis(change).to_json(), encoding="utf-8-sig")
    guidelines = tmp_path / "guidelines.json"
    guidelines.write_text(
        json.dumps(
            {
                "guidelines": [
                    {
                        "source": "CONTRIBUTING.md#java",
                        "rule": "Service methods use lower camel case.",
                        "paths": ["src/main/java/*"],
                    },
                    {"source": "web/README.md", "rule": "UNRELATED CHECK", "paths": ["web/*"]},
                ]
            }
        ),
        encoding="utf-8",
    )
    checks = tmp_path / "checks.json"
    checks.write_text(
        json.dumps(
            {
                "commit": "target",
                "diagnostics": [
                    {
                        "tool": "Checkstyle",
                        "rule": "MethodName",
                        "path": change.path.replace("/", "\\"),
                        "line": 2,
                        "message": "Method name does not match the format.",
                    },
                    {
                        "tool": "Checkstyle",
                        "rule": "HiddenDiagnostic",
                        "path": change.path,
                        "line": 1,
                        "message": "Unchanged line is not in scope.",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    enriched = _finding(
        "Align the service naming pattern",
        extra=["T1"],
        context="The repository uses camel case for service API operations, not only Java syntax.",
    )

    def respond(request):
        body = json.loads(request.content)
        payload = body["messages"][1]["content"]
        assert request.url.host == "127.0.0.1"
        assert "UNRELATED CHECK" not in payload and "DO NOT UPLOAD" not in payload
        data = json.loads(payload)
        assert [rule["id"] for rule in data["guidelines"]] == ["G1"]
        assert [record["id"] for record in data["automated_checks"]] == ["T1"]
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": json.dumps(
                        {
                            "findings": [
                                _finding("Repeats the tool finding", extra=["T1"]),
                                enriched,
                            ],
                            "limitation": None,
                        }
                    )
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    result = CliRunner().invoke(
        app,
        [
            "standards",
            str(report_file),
            "--model",
            "local-model",
            "--guidelines",
            str(guidelines),
            "--checks",
            str(checks),
        ],
    )
    assert result.exit_code == 0, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "complete"
    assert report["suppressed_duplicates"] == 1
    assert report["findings"] == [dict(enriched, path=change.path, hunk_id="H1.1")]
    assert report["guideline_evidence"]["G1"]["source"] == "CONTRIBUTING.md#java"
    assert set(report["tool_diagnostics"]) == {"T1"}
    assert report["tool_diagnostics"]["T1"]["path"] == change.path


def test_standards_rejects_unproven_preference_but_accepts_established_peer_pattern():
    pytest.importorskip("httpx")
    from codesentinel.standards_review import review_standards

    change = _named_service()
    context = ContextReport(
        commit="target",
        base_commit="base",
        changes=[
            ChangedFile(
                id="C1",
                path=change.path,
                old_path=None,
                status=FileChangeStatus.MODIFIED,
                categories=[],
            ),
        ],
        snippets=[
            Snippet(
                id=f"S{i}",
                location=Location(side="base", path=path, line=4),
                end_line=4,
                source="void placeOrder() {}",
                evidence_ids=["C1"],
            )
            for i, path in enumerate(["ShippingService.java", "InvoiceService.java"], 1)
        ],
    )

    def assess(_prompt, _payload, _schema):
        return json.dumps(
            {
                "findings": [
                    _finding("Preference disguised as rule", standards=["H1.1"]),
                    _finding("Single peer", standards=["S1"], basis="repository_pattern"),
                    _finding(
                        "Two established peers", standards=["S1", "S2"], basis="repository_pattern"
                    ),
                ],
                "limitation": None,
            }
        )

    report = review_standards(_analysis(change), assess, context=context)
    assert report.status == "partial"
    assert [finding.title for finding in report.findings] == ["Two established peers"]
    assert [gap.code for gap in report.gaps] == ["INVALID_STANDARD_EVIDENCE"] * 2


def test_standards_rejects_checks_from_another_revision_before_request():
    pytest.importorskip("httpx")
    from codesentinel.core.exceptions import CodeSentinelError
    from codesentinel.standards_review import AutomatedChecks, review_standards

    def no_review(*_args):
        pytest.fail("No Ollama request should be sent.")

    with pytest.raises(CodeSentinelError, match="target commit"):
        review_standards(
            _analysis(_named_service()),
            no_review,
            checks=AutomatedChecks(commit="different", diagnostics=[]),
        )
