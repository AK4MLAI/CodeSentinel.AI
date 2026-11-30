import json
from datetime import datetime
from difflib import unified_diff

import pytest
from typer.testing import CliRunner

from codesentinel.commit_analyzer.git.diff_collector import DiffCollector
from codesentinel.commit_analyzer.models.commit_analysis import CommitAnalysis, ComparisonStrategy
from codesentinel.commit_analyzer.models.commit_info import CommitInfo
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus
from codesentinel.context_resolver.models import ContextReport, Snippet
from codesentinel.main import app


def _analysis(*changes):
    base = CommitInfo(
        sha="base",
        short_sha="base",
        author_name="Fixture",
        author_email="fixture@example.test",
        authored_at=datetime.now(),
        committed_at=datetime.now(),
        subject="Base",
        message="",
    )
    return CommitAnalysis(
        repository={"root": "."},
        comparison_strategy=ComparisonStrategy.FIRST_PARENT,
        target_commit=base.model_copy(update={"sha": "target"}),
        base_commit=base,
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


def _finding(*ids):
    return {
        "category": "schema_compatibility",
        "title": "New schema breaks readers",
        "explanation": "Older clients query the column that the migration removes.",
        "recommendation": "Remove the column after all clients stop using it.",
        "evidence_ids": list(ids),
    }


def test_database_cli_sends_migration_and_linked_query_with_optional_cacra(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    migration = _change(
        "migrations/004.sql",
        "",
        "ALTER TABLE orders DROP COLUMN legacy_status;",
    )
    query = _change(
        "orders/repository/OrderReader.java",
        'query("SELECT id FROM orders");',
        'query("SELECT id, legacy_status FROM orders");',
    )
    unrelated = _change("README.md", "old documentation", "UNRELATED")
    analysis = _analysis(migration, query, unrelated)
    original = tmp_path / "original.json"
    original.write_text(analysis.to_json(), encoding="utf-8-sig")
    context = ContextReport(
        commit="target",
        base_commit="base",
        status="partial",
        model_status="failed",
        changes=[
            {
                "id": "C7",
                "path": query.path,
                "old_path": None,
                "status": "MODIFIED",
                "categories": [],
            },
        ],
        snippets=[
            Snippet(
                id="S1",
                location={"side": "target", "path": query.path, "line": 10},
                end_line=10,
                source="return orderReader.load();",
                evidence_ids=["C7"],
            ),
        ],
    )
    context_file = tmp_path / "context.json"
    context_file.write_text(context.model_dump_json(), encoding="utf-8-sig")
    trace = tmp_path / "db-trace.jsonl"
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert "UNRELATED" not in payload and "DO NOT UPLOAD THE BLOB" not in payload
        data = json.loads(payload)
        related = [hunk["id"] for hunk in data["related_hunks"]]
        if data["primary_hunk_id"] == "H1.1":
            assert related == ["H2.1"]
            assert data["diff"][0]["text"] == "+ALTER TABLE orders DROP COLUMN legacy_status;"
            assert data["related_hunks"][0]["text"].startswith(
                '-query("SELECT id FROM orders");\n+'
            )
            findings = [_finding("H1.1", "H2.1")]
        else:
            assert related == ["H1.1"]
            assert [snippet["id"] for snippet in data["snippets"]] == ["S1"]
            findings = []
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {"content": json.dumps({"findings": findings, "limitation": None})},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    result = CliRunner().invoke(
        app,
        [
            "database",
            str(original),
            "--context",
            str(context_file),
            "--model",
            "local-model",
            "--trace",
            str(trace),
        ],
    )
    assert result.exit_code == 0, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "complete"
    assert report["reviewed_hunk_ids"] == ["H1.1", "H2.1"]
    assert report["findings"] == [
        dict(_finding("H1.1", "H2.1"), path=migration.path, hunk_id="H1.1"),
    ]
    assert report["hunk_evidence"]["H1.1"]["new_start"] == 1
    assert report["hunk_evidence"]["H2.1"]["path"] == query.path
    events = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert [event["event"] for event in events] == ["request", "response"] * 2
    assert [event["body"] for event in events if event["event"] == "request"] == requests


def test_database_continues_after_timeout_and_does_not_send_oversized_or_secret_hunks():
    pytest.importorskip("httpx")
    from codesentinel.database_review import MAX_BATCH_BYTES, review_database
    from codesentinel.llm.providers.ollama import ReviewModelError

    changes = [
        _change(
            "queries/large.sql", "SELECT id FROM big;", "SELECT '" + "é" * 4600 + "' FROM big;"
        ),
        _change("secret.sql", "", "UPDATE accounts SET password='SECRET_FIXTURE';"),
        _change("first.sql", "", "SELECT id FROM customers;"),
        _change("second.sql", "", "SELECT * FROM orders OFFSET 10;"),
    ]
    sent = []

    def assess(_prompt, payload, _schema):
        assert len(payload.encode("utf-8")) <= MAX_BATCH_BYTES
        assert "SECRET_FIXTURE" not in payload
        ident = json.loads(payload)["primary_hunk_id"]
        sent.append(ident)
        if ident == "H3.1":
            raise ReviewModelError("Request timed out.")
        return json.dumps(
            {
                "findings": [_finding("H3.1"), _finding(ident), _finding(ident, "invented")],
                "limitation": None,
            }
        )

    report = review_database(_analysis(*changes), assess)
    assert sent == ["H3.1", "H4.1"]
    assert report.status == "partial"
    assert report.reviewed_hunk_ids == ["H4.1"]
    assert {gap.code for gap in report.gaps} == {
        "REVIEW_INPUT_BUDGET",
        "SENSITIVE_EVIDENCE",
        "REVIEW_MODEL_FAILED",
        "INVALID_FINDING_EVIDENCE",
    }
    assert [finding.evidence_ids for finding in report.findings] == [["H4.1"]]


def test_database_rejects_context_for_other_comparison_and_skips_unrelated_changes():
    pytest.importorskip("httpx")
    from codesentinel.core.exceptions import CodeSentinelError
    from codesentinel.database_review import review_database

    def assess(*_args):
        pytest.fail("No Ollama request should be sent.")

    analysis = _analysis(_change("README.md", "old documentation", "new documentation"))
    assert review_database(analysis, assess).status == "skipped"
    with pytest.raises(CodeSentinelError, match="same comparison"):
        review_database(
            analysis,
            assess,
            context=ContextReport(commit="target", base_commit="wrong"),
        )
