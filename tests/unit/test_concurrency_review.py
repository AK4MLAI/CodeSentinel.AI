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


def _change(path, old, new):
    diff = "\n".join(unified_diff(old.splitlines(), new.splitlines(), lineterm=""))
    return FileChange(
        path=path,
        status=FileChangeStatus.MODIFIED,
        hunks=DiffCollector.parse_hunks(diff),
        old_content="DO NOT UPLOAD THE BLOB",
        new_content="DO NOT UPLOAD THE BLOB",
    )


def _finding(ident, *extra_ids):
    return {
        "category": "kafka_processing",
        "title": "Offset committed before processing",
        "explanation": "A failure after the offset commits can lose the record's update.",
        "recommendation": "Commit the offset after processing succeeds.",
        "verification": "Fail between commit and update and restart the consumer.",
        "side": "target",
        "line": 2,
        "evidence_ids": [ident, *extra_ids],
    }


def test_concurrency_cli_reviews_kafka_commit_order_with_matching_local_context(
    tmp_path, monkeypatch
):
    httpx = pytest.importorskip("httpx")
    consumer = _change(
        "OrderConsumer.java",
        "void onRecord() {\n    updateOrder();\n    consumer.commitSync();\n}",
        "void onRecord() {\n    consumer.commitSync();\n    updateOrder();\n}",
    )
    path = tmp_path / "input.json"
    path.write_text(_analysis(consumer).to_json(), encoding="utf-8-sig")
    context = ContextReport(
        commit="target",
        base_commit="base",
        status="partial",
        model_status="failed",
        changes=[
            ChangedFile(
                id="C7",
                path=consumer.path,
                old_path=None,
                status=FileChangeStatus.MODIFIED,
                categories=[],
            ),
        ],
        snippets=[
            Snippet(
                id="S1",
                location=Location(side="target", path=consumer.path, line=7),
                end_line=7,
                source="orderStore.update(order);",
                evidence_ids=["C7"],
            ),
        ],
    )
    context_path = tmp_path / "context.json"
    context_path.write_text(context.model_dump_json(), encoding="utf-8-sig")
    trace = tmp_path / "concurrency.jsonl"

    def respond(request):
        body = json.loads(request.content)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert "DO NOT UPLOAD THE BLOB" not in payload
        data = json.loads(payload)
        ident = data["primary_hunk_id"]
        diff = data["diff"][0]
        assert diff["base"].splitlines()[1:3] == [
            "2:     updateOrder();",
            "3:     consumer.commitSync();",
        ]
        assert diff["target"].splitlines()[1:3] == [
            "2:     consumer.commitSync();",
            "3:     updateOrder();",
        ]
        assert [snippet["id"] for snippet in data["snippets"]] == ["S1"]
        schema = json.dumps(body["format"])
        assert '"optimistic_locking"' in schema and '"algorithmic_complexity"' not in schema
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": json.dumps({"findings": [_finding(ident, "S1")], "limitation": None})
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    result = CliRunner().invoke(
        app,
        [
            "concurrency",
            str(path),
            "--context",
            str(context_path),
            "--model",
            "local-model",
            "--trace",
            str(trace),
        ],
    )
    assert result.exit_code == 0, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "complete"
    assert report["reviewed_hunk_ids"] == ["H1.1"]
    assert report["findings"] == [dict(_finding("H1.1", "S1"), path=consumer.path, hunk_id="H1.1")]
    assert [json.loads(line)["event"] for line in trace.read_text().splitlines()] == [
        "request",
        "response",
    ]


def test_concurrency_continues_after_timeout_and_rejects_unrelated_or_unchanged_citations():
    pytest.importorskip("httpx")
    from codesentinel.concurrency_review import review_concurrency
    from codesentinel.llm.providers.ollama import ReviewModelError

    changes = _analysis(
        _change("first.java", "lock();", "run();"),
        _change(
            "second.java", "prepare();\nshared.update();", "prepare();\nshared.get().update();"
        ),
    )
    sent = []

    def assess(_prompt, payload, _schema):
        ident = json.loads(payload)["primary_hunk_id"]
        sent.append(ident)
        if ident == "H1.1":
            raise ReviewModelError("Request timed out.")
        findings = [
            dict(_finding(ident), line=1),
            _finding(ident, "H1.1"),
            dict(
                _finding(ident),
                category="race_conditions",
                explanation="Two callers can overwrite a shared value.",
            ),
        ]
        return json.dumps({"findings": findings, "limitation": "Caller scheduling is not visible."})

    report = review_concurrency(changes, assess)
    assert sent == ["H1.1", "H2.1"]
    assert report.status == "partial"
    assert report.reviewed_hunk_ids == ["H2.1"]
    assert [(item.hunk_id, item.line, item.category) for item in report.findings] == [
        ("H2.1", 2, "race_conditions"),
    ]
    assert {gap.code for gap in report.gaps} == {
        "REVIEW_MODEL_FAILED",
        "REVIEW_LIMITATION",
        "INVALID_FINDING_EVIDENCE",
    }
