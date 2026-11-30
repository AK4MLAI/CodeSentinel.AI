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
from codesentinel.context_resolver.models import (
    ChangedFile,
    ContextReport,
    DependencyPath,
    DependencyStep,
    Location,
    Relationship,
    Snippet,
    Symbol,
)
from codesentinel.main import app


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


def _finding(ident, *extra_ids):
    return {
        "category": "swallowed_failure",
        "title": "Failed save now returns success",
        "failure_scenario": "The storage call throws.",
        "explanation": "The catch block no longer propagates the failure.",
        "likely_impact": "The caller can acknowledge data that was not saved.",
        "severity": "high",
        "confidence": "high",
        "recommendation": "Re-raise the storage error or return an explicit failure.",
        "verification": "Make the storage call throw and assert the save does not report success.",
        "side": "target",
        "line": 2,
        "evidence_ids": [ident, *extra_ids],
    }


def test_error_handling_command_uses_linked_tests_and_preserves_structured_findings(
    tmp_path,
    monkeypatch,
):
    httpx = pytest.importorskip("httpx")
    change = _change(
        "Writer.java",
        "try { save(); }\ncatch (IOException e) { throw e; }",
        "try { save(); }\ncatch (IOException e) { return true; }",
    )
    original = tmp_path / "input.json"
    original.write_text(_analysis(change).to_json(), encoding="utf-8-sig")
    writer = Symbol(
        name="Writer.write()",
        kind="method",
        location=Location(side="target", path=change.path, line=1),
        end_line=2,
        is_test=False,
    )
    test = Symbol(
        name="WriterTest.failedWrite()",
        kind="method",
        location=Location(side="target", path="WriterTest.java", line=10),
        end_line=11,
        is_test=True,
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
        direct_dependencies=[
            DependencyPath(
                id="D1",
                root=writer,
                related=test,
                steps=[
                    DependencyStep(
                        source=test,
                        relationship=Relationship.CALLS,
                        target=writer,
                        evidence=test.location,
                    )
                ],
            ),
        ],
        snippets=[
            Snippet(
                id="S1",
                location=test.location,
                end_line=11,
                source="assertThrows(IOException.class, writer::write);",
                evidence_ids=["D1"],
            ),
            Snippet(
                id="S2",
                location=Location(side="base", path="Unrelated.java", line=1),
                end_line=1,
                source="UNRELATED",
                evidence_ids=["C9"],
            ),
        ],
    )
    context_file = tmp_path / "context.json"
    context_file.write_text(context.model_dump_json(), encoding="utf-8-sig")
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert "UNRELATED" not in payload and "DO NOT UPLOAD" not in payload
        data = json.loads(payload)
        hunk = data["diff"][0]
        assert "throw e" in hunk["base"] and "return true" in hunk["target"]
        assert data["dependency_paths"][0]["related_is_test"] is True
        assert [snippet["id"] for snippet in data["snippets"]] == ["S1"]
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": json.dumps(
                        {"findings": [_finding("H1.1", "S1")], "limitation": None}
                    )
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    trace = tmp_path / "trace.jsonl"
    result = CliRunner().invoke(
        app,
        [
            "error-handling",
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
    assert report["findings"] == [dict(_finding("H1.1", "S1"), path=change.path, hunk_id="H1.1")]
    assert len(requests) == 1
    assert [json.loads(line)["event"] for line in trace.read_text().splitlines()] == [
        "request",
        "response",
    ]


def test_error_handling_separates_limitations_and_rejects_nontraceable_findings():
    pytest.importorskip("httpx")
    from codesentinel.error_handling_review import review_error_handling

    changes = _analysis(
        _change("first.py", "try:\n    save()", "try:\n    log()"),
        _change("second.py", "try:\n    save()", "try:\n    retry()"),
        _change("unrelated.py", "n = 8", "n = 9"),
    )

    def assess(_prompt, payload, _schema):
        ident = json.loads(payload)["primary_hunk_id"]
        if ident == "H1.1":
            return json.dumps(
                {
                    "findings": [dict(_finding(ident), confidence="low")],
                    "limitation": None,
                }
            )
        if ident == "H2.1":
            return json.dumps(
                {
                    "findings": [_finding(ident, "H1.1"), dict(_finding(ident), line=1)],
                    "limitation": "Retryability is not visible in the callee contract.",
                }
            )
        return '{"findings":[],"limitation":null}'

    report = review_error_handling(changes, assess)
    assert report.status == "partial"
    assert report.reviewed_hunk_ids == ["H2.1", "H3.1"]
    assert not report.findings
    assert {(gap.path, gap.code) for gap in report.gaps} == {
        ("first.py", "INVALID_REVIEW_RESPONSE"),
        ("second.py", "INVALID_FINDING_EVIDENCE"),
        ("second.py", "REVIEW_LIMITATION"),
    }
