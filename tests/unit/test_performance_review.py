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


def _change(path, old, new, *, old_path=None):
    diff = "\n".join(unified_diff(old.splitlines(), new.splitlines(), lineterm=""))
    return FileChange(
        path=path,
        old_path=old_path,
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


def _finding(ident, *extra_ids, line=2, side="target"):
    return {
        "category": "kafka_throughput",
        "title": "Batches are no longer accumulated",
        "explanation": "Sending one record at a time increases overhead under sustained load.",
        "recommendation": "Preserve the previous batch allowance.",
        "verification": "Compare requests and records per batch under the same workload.",
        "side": side,
        "line": line,
        "evidence_ids": [ident, *extra_ids],
    }


def test_performance_cli_reviews_kafka_config_with_bounded_optional_context(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    config = _change("application.yml", "kafka:\n  batch.size: 16384", "kafka:\n  batch.size: 0")
    analysis = _analysis(config, _change("README.md", "old documentation", "UNRELATED"))
    original = tmp_path / "original.json"
    original.write_text(analysis.to_json(), encoding="utf-8-sig")
    context = ContextReport(
        commit="target",
        base_commit="base",
        status="partial",
        model_status="failed",
        changes=[
            ChangedFile(
                id="C7",
                path=config.path,
                old_path=None,
                status=FileChangeStatus.MODIFIED,
                categories=[],
            ),
        ],
        snippets=[
            Snippet(
                id="S1",
                location=Location(side="target", path=config.path, line=1),
                end_line=2,
                source="kafka:\n  batch.size: 0",
                evidence_ids=["C7"],
            ),
            Snippet(
                id="S9",
                location=Location(side="target", path="Unused.java", line=1),
                end_line=2,
                source="UNRELATED",
                evidence_ids=["C9"],
            ),
        ],
    )
    context_path = tmp_path / "context.json"
    context_path.write_text(context.model_dump_json(), encoding="utf-8-sig")
    trace = tmp_path / "perf-trace.jsonl"
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert "UNRELATED" not in payload and "DO NOT UPLOAD THE BLOB" not in payload
        data = json.loads(payload)
        ident = data["primary_hunk_id"]
        assert ident == "H1.1"
        assert ["-", 2, None, "  batch.size: 16384"] in data["diff"][0]["lines"]
        assert ["+", None, 2, "  batch.size: 0"] in data["diff"][0]["lines"]
        assert data["diff"][0]["changed_lines"] == {"base": [2], "target": [2]}
        assert [snippet["id"] for snippet in data["snippets"]] == ["S1"]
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
            "performance",
            str(original),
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
    assert report["findings"] == [
        dict(_finding("H1.1", "S1"), path=config.path, hunk_id="H1.1"),
    ]
    assert report["hunk_evidence"]["H1.1"]["new_start"] == 1
    request, response = map(json.loads, trace.read_text(encoding="utf-8").splitlines())
    assert request == {"event": "request", "body": requests[0]}
    assert response["event"] == "response"


def test_performance_keeps_coverage_gaps_and_only_accepts_changed_line_citations():
    pytest.importorskip("httpx")
    from codesentinel.llm.providers.ollama import ReviewModelError
    from codesentinel.performance_review import MAX_BATCH_BYTES, review_performance

    changes = _analysis(
        _change("large.py", "", "é" * 4600),
        _change("secrets/config.py", "", 'password = "SECRET_FIXTURE"'),
        _change("worker.py", "return()\nline()", "different()\nline()"),
        _change("batch.py", "setup()\nold()\nend()", "setup()\nend()", old_path="old_batch.py"),
    )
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
                "findings": [
                    _finding(ident, side="base"),
                    _finding(ident, side="target"),
                    _finding(ident, "not-sent", side="base"),
                    _finding("H3.1", side="base"),
                ],
                "limitation": None,
            }
        )

    report = review_performance(changes, assess)
    assert sent == ["H3.1", "H4.1"]
    assert report.status == "partial"
    assert report.reviewed_hunk_ids == ["H4.1"]
    assert {gap.code for gap in report.gaps} == {
        "REVIEW_INPUT_BUDGET",
        "EXCLUDED_PATH",
        "REVIEW_MODEL_FAILED",
        "INVALID_FINDING_EVIDENCE",
    }
    assert [(item.path, item.side, item.line) for item in report.findings] == [
        ("old_batch.py", "base", 2),
    ]


def test_performance_rejects_context_for_another_base_before_request():
    pytest.importorskip("httpx")
    from codesentinel.core.exceptions import CodeSentinelError
    from codesentinel.performance_review import review_performance

    def no_review(*_args):
        pytest.fail("No Ollama request should be sent.")

    with pytest.raises(CodeSentinelError, match="same comparison"):
        review_performance(
            _analysis(),
            no_review,
            context=ContextReport(commit="target", base_commit="wrong"),
        )
