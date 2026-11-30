import json
import subprocess

import pytest
from typer.testing import CliRunner

from codesentinel.main import app


def git(repository, *args):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def create_repository(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")

    file = tmp_path / "sample.py"
    file.write_text("value = 1\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Initial commit")
    base = git(tmp_path, "rev-parse", "HEAD").stdout.strip()

    file.write_text("value = 2\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "Update value")
    target = git(tmp_path, "rev-parse", "HEAD").stdout.strip()
    return base, target


def test_analyze_command_writes_json_to_stdout_for_head_and_range(tmp_path):
    base, target = create_repository(tmp_path)
    runner = CliRunner()

    head_result = runner.invoke(app, ["analyze", "--repo", str(tmp_path)])
    range_result = runner.invoke(app, ["analyze", f"{base}..{target}", "--repo", str(tmp_path)])

    assert head_result.exit_code == 0
    assert json.loads(head_result.output)["target_commit"]["sha"] == target
    assert range_result.exit_code == 0
    assert json.loads(range_result.output)["comparison_strategy"] == "EXPLICIT_RANGE"


def test_analyze_command_writes_auto_named_report_to_directory(tmp_path):
    _, target = create_repository(tmp_path)
    reports_directory = tmp_path / "reports"
    runner = CliRunner()

    result = runner.invoke(
        app,
        ["analyze", "HEAD", "--repo", str(tmp_path), "--output", f"{reports_directory}/"],
    )

    report_path = reports_directory / f"commit-analysis-{target[:7]}.json"
    assert result.exit_code == 0
    assert report_path.exists()
    assert json.loads(report_path.read_text(encoding="utf-8"))["target_commit"]["sha"] == target


def test_review_anchors_findings_and_reports_missing_coverage(tmp_path, monkeypatch):
    pytest.importorskip("httpx")
    from codesentinel.llm.providers import ollama

    create_repository(tmp_path)
    runner = CliRunner()
    path = tmp_path / "original.json"
    result = runner.invoke(app, ["analyze", "--repo", str(tmp_path), "--output", str(path)])
    assert result.exit_code == 0
    analysis = json.loads(path.read_bytes())
    second_change = dict(analysis["changes"][0], path="second.py")
    analysis["changes"].append(second_change)
    analysis["changes"].append({"path": "image.png", "status": "ADDED", "is_binary": True})
    path.write_text(json.dumps(analysis), encoding="utf-8")
    original = path.read_bytes()
    reviewed = []
    trace = tmp_path / "logs" / "ollama.jsonl"

    def review(_client, _model, _prompt, payload, _schema, *, trace=None):
        assert trace is None
        reviewed.append(json.loads(payload))
        if reviewed[-1]["path"] == "second.py":
            return json.dumps({"limitation": None, "findings": []})
        return json.dumps(
            {
                "limitation": None,
                "findings": [
                    {
                        "side": "target",
                        "line": 1,
                        "title": "Changed threshold",
                        "explanation": "The new threshold rejects the previously accepted value.",
                    },
                    {
                        "side": "target",
                        "line": 999,
                        "title": "Invented location",
                        "explanation": "Not anchored to the diff.",
                    },
                ],
            }
        )

    monkeypatch.setattr(ollama, "request_review", review)
    result = runner.invoke(app, ["review", str(path), "--model", "fixture"])
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["status"] == "partial"
    assert report["reviewed_hunks"] == 2
    assert [(f["path"], f["line"]) for f in report["findings"]] == [("sample.py", 1)]
    assert {gap["path"] for gap in report["gaps"]} == {"sample.py", "image.png"}
    assert {item["path"] for item in reviewed} == {"sample.py", "second.py"}
    assert {line["line_type"] for line in reviewed[0]["lines"]} == {"ADDED", "DELETED"}
    assert path.read_bytes() == original
    assert not trace.exists()


def test_review_trace_keeps_raw_response_for_rejected_finding(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    create_repository(tmp_path)
    runner = CliRunner()
    path = tmp_path / "original.json"
    assert runner.invoke(app, ["analyze", "--repo", str(tmp_path), "-o", str(path)]).exit_code == 0
    trace = tmp_path / "logs" / "ollama.jsonl"
    raw = json.dumps(
        {
            "done": True,
            "message": {
                "content": json.dumps(
                    {
                        "limitation": None,
                        "findings": [
                            {
                                "side": "target",
                                "line": 999,
                                "title": "Rejected",
                                "explanation": "No matching changed line.",
                            }
                        ],
                    }
                )
            },
        }
    )
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, text=raw)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    args = ["review", str(path), "--model", "fixture", "--trace", str(trace)]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert json.loads(result.stdout)["findings"] == []
    request, response = map(json.loads, trace.read_text(encoding="utf-8").splitlines())
    assert request == {"event": "request", "body": requests[0]}
    assert json.loads(request["body"]["messages"][1]["content"])["path"] == "sample.py"
    assert response == {"event": "response", "status_code": 200, "body": raw}

    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "trace path already exists" in result.stderr
    assert len(requests) == 1


def test_ollama_unfinished_response_fails_explicitly():
    httpx = pytest.importorskip("httpx")
    from codesentinel.llm.providers.ollama import ReviewModelError, request_review

    def respond(request):
        body = json.loads(request.content)
        assert request.url.host == "127.0.0.1"
        assert body["format"] == {"type": "object"}
        assert [message["role"] for message in body["messages"]] == ["system", "user"]
        return httpx.Response(
            200,
            json={
                "done": True,
                "done_reason": "length",
                "message": {"content": "{}"},
            },
        )

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ReviewModelError, match="did not finish"):
            request_review(client, "fixture", "rules", "diff", {"type": "object"})
