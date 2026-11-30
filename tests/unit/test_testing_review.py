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


def _finding(*extras, kind="test_regression"):
    return {
        "category": "boundary_conditions",
        "kind": kind,
        "title": "Assert the exact threshold",
        "scenario": "Call eligible with exactly 100.",
        "expected_result": "The result is true.",
        "explanation": "The available test does not assert eligibility at exactly 100.",
        "recommendation": "Add the exact threshold case.",
        "verification": "The test should fail if >= is changed to >.",
        "side": "target",
        "line": 2,
        "evidence_ids": list(extras),
    }


def test_testing_cli_supplies_matching_test_diff_and_excludes_unrelated_tests(
    tmp_path, monkeypatch
):
    httpx = pytest.importorskip("httpx")
    implementation = _change(
        "src/pricing.py",
        "def eligible(value):\n    return value > 100",
        "def eligible(value):\n    return value >= 100",
    )
    test = _change(
        "tests/test_pricing.py",
        "def test_exact():\n    assert not eligible(100)",
        "def test_exact():\n    eligible(100)",
    )
    unrelated = _change("tests/test_delivery.py", "assert deliver(1)", "assert deliver(7)")
    original = tmp_path / "input.json"
    original.write_text(_analysis(implementation, test, unrelated).to_json(), encoding="utf-8-sig")
    requests = []

    def respond(request):
        body = json.loads(request.content)
        assert request.url.host == "127.0.0.1"
        payload = body["messages"][1]["content"]
        assert len(payload.encode("utf-8")) <= 9_000
        assert "DO NOT UPLOAD THE BLOB" not in payload
        data = json.loads(payload)
        ident = data["primary_hunk_id"]
        requests.append(ident)
        findings = []
        if ident == "H1.1":
            [related] = data["related_test_diffs"]
            assert related["id"] == "T2.1" and related["path"] == test.path
            assert "assert not eligible(100)" in payload
            assert unrelated.path not in payload and "deliver(7)" not in payload
        elif ident == "H2.1":
            [related] = data["related_production_diffs"]
            assert related["id"] == "P1.1" and related["path"] == implementation.path
            assert "return value >= 100" in payload
            findings = [_finding("P1.1")]
        else:
            assert "related_production_diffs" not in data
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
            "testing",
            str(original),
            "--model",
            "local-model",
            "--trace",
            str(trace),
        ],
    )
    assert result.exit_code == 0, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert requests == ["H1.1", "H2.1", "H3.1"]
    assert report["status"] == "complete"
    assert report["test_evidence"]["T2.1"]["path"] == test.path
    assert report["production_evidence"]["P1.1"]["path"] == implementation.path
    assert report["findings"] == [
        dict(_finding("H2.1", "P1.1"), path=test.path, hunk_id="H2.1"),
    ]
    assert [json.loads(line)["event"] for line in trace.read_text().splitlines()] == [
        "request",
        "response",
    ] * 3


def test_testing_requires_test_source_for_regression_but_accepts_concrete_suggestion():
    pytest.importorskip("httpx")
    from codesentinel.testing_review import review_testing

    change = _change(
        "pricing.py",
        "def eligible(value):\n    return value > 100",
        "def eligible(value):\n    return value >= 100",
    )

    def assess(_prompt, _payload, _schema):
        return json.dumps(
            {
                "findings": [
                    dict(_finding(), title="Unsupported test regression"),
                    _finding(kind="coverage_suggestion"),
                ],
                "limitation": "No linked test source is visible.",
            }
        )

    report = review_testing(_analysis(change), assess)
    assert report.status == "partial"
    assert [(item.kind, item.evidence_ids) for item in report.findings] == [
        ("coverage_suggestion", ["H1.1"]),
    ]
    assert {gap.code for gap in report.gaps} == {"REVIEW_LIMITATION", "INVALID_TEST_EVIDENCE"}


def test_testing_does_not_link_same_named_test_to_ambiguous_production_paths():
    pytest.importorskip("httpx")
    from codesentinel.testing_review import review_testing

    changes = _analysis(
        _change("billing/Service.java", "return 1;", "return 2;"),
        _change("catalog/Service.java", "return 3;", "return 4;"),
        _change("tests/ServiceTest.java", "assertEquals(1, count());", "assertEquals(2, count());"),
    )

    def assess(_prompt, payload, _schema):
        assert not {"related_test_diffs", "related_production_diffs"} & json.loads(payload).keys()
        return '{"findings":[],"limitation":null}'

    report = review_testing(changes, assess)
    assert report.status == "complete" and not report.findings and not report.test_evidence
