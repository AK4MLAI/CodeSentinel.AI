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

_RULE = "    amount = calculate_discount(order)\n    net_total = order.total - amount"


def _change(path, old, new):
    diff = "\n".join(unified_diff(old.splitlines(), new.splitlines(), lineterm=""))
    return FileChange(
        path=path,
        status=FileChangeStatus.MODIFIED,
        hunks=DiffCollector.parse_hunks(diff),
        old_content="DO NOT UPLOAD THE BLOB",
        new_content="DO NOT UPLOAD THE BLOB",
    )


def _analysis(*changes):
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
        changes=list(changes),
    )


def _finding(ident, *extras, category="duplication"):
    return {
        "category": category,
        "title": f"Maintenance cost: {category}",
        "change_scenario": "Changing how a discount is deducted.",
        "maintenance_cost": "The same pricing rule must be updated in two entry points.",
        "explanation": "The new checkout branch copies the existing discount application.",
        "recommendation": "Reuse the shared discount operation.",
        "verification": "Verify both entry points exercise the same pricing case.",
        "side": "target",
        "line": 2,
        "evidence_ids": [ident, *extras],
    }


def test_maintainability_cli_sends_similar_changed_hunk_without_full_source(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    checkout = _change(
        "checkout.py",
        "def checkout(order):\n    return order.total",
        f"def checkout(order):\n{_RULE}\n    return net_total",
    )
    quote = _change(
        "quote.py",
        f"def quote(order):\n{_RULE}\n    return net_total",
        f"def quote(order):\n{_RULE}\n    return quote_result(net_total)",
    )
    secret = _change("secrets/config.py", "", f'{_RULE}\n    password = "SECRET_FIXTURE"')
    original = tmp_path / "input.json"
    original.write_text(_analysis(checkout, quote, secret).to_json(), encoding="utf-8-sig")
    requests = []

    def respond(request):
        body = json.loads(request.content)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert "DO NOT UPLOAD THE BLOB" not in payload and "SECRET_FIXTURE" not in payload
        assert len(payload.encode("utf-8")) <= 9_000
        data = json.loads(payload)
        ident = data["primary_hunk_id"]
        requests.append(ident)
        findings = []
        if ident == "H1.1":
            assert data["similar_excerpts"] == [
                {
                    "id": "M2.1.2",
                    "path": "quote.py",
                    "line": 2,
                    "end_line": 3,
                    "lines": [line.strip() for line in _RULE.splitlines()],
                }
            ]
            findings = [dict(_finding(ident, "M2.1.2"), evidence_ids=["M2.1.2"])]
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {"content": json.dumps({"findings": findings, "limitation": None})},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    trace = tmp_path / "trace.jsonl"
    result = CliRunner().invoke(
        app,
        [
            "maintainability",
            str(original),
            "--model",
            "local-model",
            "--trace",
            str(trace),
        ],
    )
    assert result.exit_code == 1, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "partial"
    assert requests == ["H1.1", "H2.1"]
    assert report["findings"] == [
        dict(_finding("H1.1", "M2.1.2"), path="checkout.py", hunk_id="H1.1", scope="repository")
    ]
    assert report["similar_evidence"] == {"M2.1.2": {"path": "quote.py", "line": 2, "end_line": 3}}
    assert [json.loads(line)["event"] for line in trace.read_text().splitlines()] == [
        "request",
        "response",
        "request",
        "response",
    ]


def test_maintainability_distinguishes_local_cost_from_repository_claims():
    pytest.importorskip("httpx")
    from codesentinel.maintainability_review import review_maintainability

    change = _change(
        "Controller.java",
        "void dispatch() {\n    service.dispatch();\n}",
        "void dispatch() {\n    GlobalRegistry.getStore().dispatch();\n}",
    )
    context = ContextReport(
        commit="target",
        base_commit="base",
        status="partial",
        model_status="failed",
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
                id="S1",
                location=Location(side="base", path="BillingController.java", line=3),
                end_line=3,
                source="service.dispatch();",
                evidence_ids=["C1"],
            ),
        ],
    )

    def assess(_prompt, payload, _schema):
        data = json.loads(payload)
        ident = data["primary_hunk_id"]
        assert [snippet["id"] for snippet in data["snippets"]] == ["S1"]
        return json.dumps(
            {
                "findings": [
                    dict(
                        _finding(ident, category="architectural_consistency"),
                        title="Unproven drift",
                    ),
                    _finding(ident, category="testability"),
                    _finding(ident, "not-sent", category="fragility"),
                    _finding(ident, "S1", category="architectural_consistency"),
                ],
                "limitation": None,
            }
        )

    report = review_maintainability(_analysis(change), assess, context=context)
    assert report.status == "partial"
    assert [(item.category, item.scope) for item in report.findings] == [
        ("testability", "hunk"),
        ("architectural_consistency", "repository"),
    ]
    assert {gap.code for gap in report.gaps} == {
        "INVALID_MAINTAINABILITY_EVIDENCE",
        "INVALID_FINDING_EVIDENCE",
    }
