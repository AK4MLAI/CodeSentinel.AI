import json

import pytest
from typer.testing import CliRunner

from codesentinel.context_resolver.models import (
    ChangedFile,
    ContextGap,
    ContextReport,
    DependencyPath,
    DependencyStep,
    Location,
    Relationship,
    Snippet,
    Symbol,
)
from codesentinel.main import app


def _change(ident, path):
    return ChangedFile(id=ident, path=path, old_path=None, status="MODIFIED", categories=[])


def _snippet(ident, change, source, *, side="target", links=()):
    return Snippet(
        id=ident,
        location=Location(path=change.path, line=4, side=side),
        end_line=4,
        source=source,
        evidence_ids=[change.id, *links],
    )


def _dependency(ident, change, relationship):
    root = Symbol(
        name="orders.api.Orders.retry()",
        kind="method",
        location=Location(path=change.path, line=4, side="target"),
        end_line=5,
        is_test=False,
    )
    target = Symbol(
        name="orders.storage.JdbcOrders.retry()",
        kind="method",
        location=Location(path="orders/storage/JdbcOrders.java", line=10, side="target"),
        end_line=13,
        is_test=False,
    )
    return DependencyPath(
        id=ident,
        root=root,
        related=target,
        steps=[
            DependencyStep(
                source=root,
                target=target,
                relationship=relationship,
                evidence=root.location,
            )
        ],
    )


def _finding(*evidence):
    return {
        "category": "layering",
        "title": "Orders bypasses the service",
        "explanation": "The controller now writes through the concrete storage adapter.",
        "recommendation": "Route retries through the application service.",
        "evidence_ids": list(evidence),
    }


def test_architecture_cli_reviews_local_evidence_even_if_cacra_model_failed(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    orders = _change("C1", "orders/api/Orders.java")
    context = ContextReport(
        commit="target",
        base_commit="base",
        status="partial",
        model_status="failed",
        changes=[orders],
        direct_dependencies=[_dependency("D1", orders, Relationship.CALLS)],
        snippets=[
            _snippet("S1", orders, "return orderService.retry();", side="base"),
            _snippet("S2", orders, "return jdbcOrders.retry();", links=["D1"]),
        ],
        gaps=[
            ContextGap(code="MODEL_ASSESSMENT_FAILED", message="Previous model timed out."),
            ContextGap(code="MODEL_INPUT_BUDGET", message="Previous request omitted D1."),
        ],
    )
    path = tmp_path / "context.json"
    path.write_text(context.model_dump_json(), encoding="utf-8-sig")
    trace = tmp_path / "logs" / "architecture.jsonl"
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        assert request.url.host == "127.0.0.1"
        payload = json.loads(body["messages"][1]["content"])
        assert payload["incomplete"] is False
        assert payload["change"]["id"] == "C1"
        assert payload["dependency_paths"][0]["steps"][0]["relationship"] == "calls"
        assert {s["location"]["side"] for s in payload["snippets"]} == {"base", "target"}
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": json.dumps(
                        {"findings": [_finding("D1", "S1", "S2")], "limitation": None}
                    )
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    result = CliRunner().invoke(
        app,
        ["architecture", str(path), "--model", "local-model", "--trace", str(trace)],
    )
    assert result.exit_code == 0, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "complete"
    assert report["reviewed_change_ids"] == ["C1"]
    assert report["findings"] == [
        dict(_finding("D1", "S1", "S2"), change_id="C1", path=orders.path)
    ]
    request, response = map(json.loads, trace.read_text(encoding="utf-8").splitlines())
    assert request == {"event": "request", "body": requests[0]}
    assert response["event"] == "response"


def test_architecture_prioritizes_call_evidence_and_respects_utf8_budget():
    pytest.importorskip("httpx")
    from codesentinel.architecture_review import MAX_BATCH_BYTES, review_architecture

    orders = _change("C1", "orders/api/Orders.java")
    calls = _dependency("D30", orders, Relationship.CALLS)
    context = ContextReport(
        commit="target",
        base_commit="base",
        changes=[orders],
        direct_dependencies=[
            *[_dependency(f"D{i}", orders, Relationship.REFERENCES) for i in range(1, 21)],
            calls,
        ],
        snippets=[
            *[_snippet(f"S{i}", orders, "é" * 450, links=[f"D{i}"]) for i in range(1, 21)],
            _snippet("S30", orders, "return jdbcOrders.retry();", links=[calls.id]),
        ],
    )
    payloads = []

    def assess(_prompt, payload, _schema):
        payloads.append(payload)
        return '{"findings":[],"limitation":null}'

    report = review_architecture(context, assess)
    assert len(payloads) == 1
    assert 7_000 < len(payloads[0].encode("utf-8")) <= MAX_BATCH_BYTES
    sent = json.loads(payloads[0])
    assert sent["incomplete"] is True
    assert sent["dependency_paths"][0]["id"] == "D30"
    assert sent["snippets"][0]["id"] == "S30"
    assert report.status == "partial"
    assert {gap.code for gap in report.gaps} == {"REVIEW_INPUT_BUDGET"}


def test_architecture_rejects_cross_batch_citations_and_continues_after_timeout():
    pytest.importorskip("httpx")
    from codesentinel.architecture_review import review_architecture
    from codesentinel.llm.providers.ollama import ReviewModelError

    first = _change("C1", "First.java")
    second = _change("C2", "Second.java")
    third = _change("C3", "settings.yml")
    context = ContextReport(
        commit="target",
        base_commit="base",
        changes=[first, second, third],
        snippets=[_snippet("S1", first, "first();"), _snippet("S2", second, "second();")],
        gaps=[ContextGap(code="SOURCE_UNSUPPORTED", path=third.path, message="Not Java.")],
    )
    sent = {}

    def assess(_prompt, payload, _schema):
        data = json.loads(payload)
        ident = data["change"]["id"]
        sent[ident] = [s["id"] for s in data["snippets"]]
        if ident == "C1":
            raise ReviewModelError("Request timed out.")
        return json.dumps(
            {
                "findings": [_finding("S1"), _finding("C2"), _finding("C2", "S2")],
                "limitation": None,
            }
        )

    report = review_architecture(context, assess)
    assert sent == {"C1": ["S1"], "C2": ["S2"]}
    assert report.status == "partial"
    assert report.reviewed_change_ids == ["C2"]
    assert [f.evidence_ids for f in report.findings] == [["C2", "S2"]]
    assert {(gap.path, gap.code) for gap in report.gaps} == {
        ("First.java", "REVIEW_MODEL_FAILED"),
        ("Second.java", "INVALID_FINDING_EVIDENCE"),
        ("settings.yml", "SOURCE_UNSUPPORTED"),
        ("settings.yml", "NO_ARCHITECTURE_EVIDENCE"),
    }
