import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from codesentinel.commit_analyzer.analyzer import CommitAnalyzer
from codesentinel.commit_analyzer.config import ExclusionSettings
from codesentinel.commit_analyzer.git.git_client import GitClient
from codesentinel.context_resolver.assessment import MAX_MODEL_BYTES
from codesentinel.context_resolver.models import ContextReport, ReviewAgent
from codesentinel.main import app


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def resolve_context():
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_java")
    from codesentinel.context_resolver.resolver import resolve_context as resolve

    return resolve


@pytest.fixture
def repo(tmp_path, resolve_context):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Test User")
    git(tmp_path, "config", "user.email", "test@example.com")
    return tmp_path


def commit(repo, files):
    for path, content in files.items():
        file = repo / Path(path)
        if content is None:
            file.unlink()
        else:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "Fixture")


def model_result(payload, **overrides):
    document = json.loads(payload)
    return json.dumps(
        {
            "risk_level": "MEDIUM",
            "risk_reason": "Behavior changed.",
            "risk_evidence_ids": [document["changes"][0]["id"]],
            "recommendations": [],
            "relevant_snippet_ids": [item["id"] for item in document["snippets"][:2]],
            **overrides,
        }
    )


def test_context_links_java_snapshots_and_sends_only_bounded_evidence(repo, monkeypatch):
    httpx = pytest.importorskip("httpx")
    pricing = """package app;
class Pricing implements Port {
    public int price() {
        return Rates.base() + %d;
    }
}
"""
    commit(
        repo,
        {
            "app/Pricing.java": pricing % 1,
            "api/Port.java": "package api;\npublic interface Port { int price(); }\n",
            "app/Rates.java": """package app;
class Rates {
    static int base() { return Tax.amount(); }
}
""",
            "app/Tax.java": "package app;\nclass Tax { static int amount() { return 7; } }\n",
            "app/Special.java": """package app;
class Special extends Pricing {
    public int price() { return super.price(); }
}
""",
            "app/Use.java": """package app;
class Use {
    int total(Pricing pricing) { return pricing.price(); }
}
""",
            "tests/PriceTest.java": """package app;
class PriceTest {
    void testPrice(Pricing service) { assert service.price() > 0; }
    java.util.function.IntSupplier supplier(Pricing service) { return service::price; }
}
""",
            "other/Noise.java": 'package other;\nclass Noise { String marker = "UNRELATED"; }\n',
            "private/Hidden.java": (
                "package app;\nclass Hidden { int probe(Pricing p) { return p.price(); } }\n"
            ),
        }
        | {
            "app/Pricing.java": (pricing % 1).replace(
                "package app;", "package app; import api.Port;"
            )
        },
    )
    original = (pricing % 2).replace("package app;", "package app; import api.Port;")
    commit(repo, {"app/Pricing.java": original})
    (repo / "app" / "Pricing.java").write_text("UNCOMMITTED", encoding="utf-8")
    config = repo / "analyzer.yml"
    config.write_text("analysis:\n  exclusions:\n    directories: [private]\n", encoding="utf-8")
    analysis = CommitAnalyzer(repo, config_path=config).analyze_latest()
    report_path = analysis.write_json(repo / "original.json")
    read_blobs, requests = [], []
    execute = GitClient.execute_bytes

    def track_reads(client, *args, **kwargs):
        if args[:2] == ("cat-file", "blob"):
            read_blobs.append(args[2].split(":", 1)[1])
        return execute(client, *args, **kwargs)

    def respond(request):
        assert request.url.host == "127.0.0.1"
        body = json.loads(request.content)
        payload = body["messages"][1]["content"]
        requests.append(payload)
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": model_result(
                        payload,
                        recommendations=[
                            {
                                "agent": "testing",
                                "reason": "Pricing changed.",
                                "evidence_ids": ["C1"],
                            }
                        ],
                    )
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(GitClient, "execute_bytes", track_reads)
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    result = CliRunner().invoke(
        app,
        [
            "context",
            str(report_path),
            "--config",
            str(config),
            "--model",
            "local-model",
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    report = ContextReport.model_validate_json(result.stdout)
    assert report.commit == analysis.target_commit.sha
    assert {(item.name, item.location.side) for item in report.changes[0].changed_symbols} == {
        ("app.Pricing.price()", "base"),
        ("app.Pricing.price()", "target"),
    }
    direct = {
        (step.source.name, step.relationship, step.target.name)
        for path in report.direct_dependencies
        for step in path.steps
    }
    assert ("app.Pricing.price()", "calls", "app.Rates.base()") in direct
    assert ("app.Use.total(Pricing)", "calls", "app.Pricing.price()") in direct
    assert ("app.Special.price()", "overrides", "app.Pricing.price()") in direct
    assert ("app.Pricing.price()", "implements_method", "api.Port.price()") in direct
    assert ("app.PriceTest.supplier(Pricing)", "method_reference", "app.Pricing.price()") in direct
    assert all(len(path.steps) == 1 for path in report.direct_dependencies)
    indirect = {
        (path.related.name, tuple(step.relationship for step in path.steps))
        for path in report.indirect_dependencies
    }
    assert ("app.Tax.amount()", ("calls", "calls")) in indirect
    assert ("app.Special", ("declared_in", "extends")) in indirect
    assert ("api.Port", ("declared_in", "implements")) in indirect
    assert ("app.Use", ("declared_in", "references")) in indirect
    assert all(len(path.steps) == 2 for path in report.indirect_dependencies)
    assert "app.PriceTest.testPrice(Pricing)" in {item.name for item in report.related_tests}
    assert next(
        route for route in report.routes if route.agent == ReviewAgent.TESTING
    ).decision == ("recommended")
    assert report.risk.level == "MEDIUM"
    assert report.recommended_snippet_ids
    assert len(requests) == 1
    assert len(requests[0].encode("utf-8")) <= MAX_MODEL_BYTES
    assert all(term not in requests[0] for term in ("UNRELATED", "UNCOMMITTED", "Hidden"))
    assert {"other/Noise.java", "private/Hidden.java"}.isdisjoint(read_blobs)
    assert {"app/Tax.java", "tests/PriceTest.java"} <= set(read_blobs)
    assert {"+ 1;", "+ 2;"} <= {
        token
        for excerpt in report.snippets
        for token in ("+ 1;", "+ 2;")
        if token in excerpt.source
    }


def test_context_trace_logs_raw_rejected_model_response_without_overwriting(repo, monkeypatch):
    httpx = pytest.importorskip("httpx")
    commit(repo, {"Example.java": "class Example { int price() { return 1; } }\n"})
    analysis = CommitAnalyzer(repo).analyze_latest()
    report_path = analysis.write_json(repo / "original.json")
    trace_path = repo / "logs" / "cacra.jsonl"
    raw_response = '{"done":true,"message":{"content":"not a valid assessment"}}'
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, text=raw_response)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: client)
    runner = CliRunner()
    args = ["context", str(report_path), "--model", "local-model", "--trace", str(trace_path)]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert json.loads(result.stdout)["model_status"] == "failed"
    original_trace = trace_path.read_text(encoding="utf-8")
    request, response = map(json.loads, original_trace.splitlines())
    assert request == {"event": "request", "body": requests[0]}
    assert response == {"event": "response", "status_code": 200, "body": raw_response}

    repeated = runner.invoke(app, args)
    assert repeated.exit_code == 1
    assert "trace path already exists" in repeated.stderr
    assert trace_path.read_text(encoding="utf-8") == original_trace
    assert len(requests) == 1


@pytest.mark.parametrize(
    ("updated", "expected"),
    [
        ('logger.info("New message");', "logging_only"),
        ('logger.debug("New message");', "model"),
        ('logger.info("New audit message");', "model"),
        ("logger.info(fetchMessage());", "model"),
    ],
)
def test_logging_only_requires_a_plain_message_edit(repo, resolve_context, updated, expected):
    declaration = """import org.slf4j.Logger;
class Example {
    void process(Logger logger) {
        %s
    }
    String fetchMessage() { return "computed"; }
}
"""
    commit(repo, {"Example.java": declaration % 'logger.info("Old message");'})
    commit(repo, {"Example.java": declaration % updated})
    analyzer = CommitAnalyzer(repo)
    report = resolve_context(
        analyzer.analyze_latest(),
        analyzer.git_client,
        analyzer.config.analysis.exclusions,
        lambda _prompt, payload, _schema: model_result(
            payload,
            risk_level="HIGH",
            recommendations=[
                {"agent": "security", "reason": "Model suggestion.", "evidence_ids": ["C1"]},
            ],
        ),
    )
    assert report.risk.source == expected
    routes = {route.agent: route.decision for route in report.routes}
    if expected == "logging_only":
        assert report.risk.level == "LOW"
        assert routes[ReviewAgent.MAINTAINABILITY] == "recommended"
        assert all(
            routes[agent] == "not_indicated"
            for agent in (
                ReviewAgent.ARCHITECTURE,
                ReviewAgent.DATABASE,
                ReviewAgent.SECURITY,
            )
        )
    else:
        assert report.risk.level == "HIGH"
        assert routes[ReviewAgent.SECURITY] == "recommended"


def test_deleted_java_relationships_remain_even_if_model_cites_unknown_evidence(
    repo,
    resolve_context,
):
    commit(
        repo,
        {
            "Feature.java": "class Feature { static int value() { return 1; } }\n",
            "Caller.java": "class Caller { int call() { return Feature.value(); } }\n",
        },
    )
    commit(repo, {"Feature.java": None})
    analyzer = CommitAnalyzer(repo)
    report = resolve_context(
        analyzer.analyze_latest(),
        analyzer.git_client,
        analyzer.config.analysis.exclusions,
        lambda _prompt, payload, _schema: model_result(payload, risk_evidence_ids=["invented"]),
    )
    assert report.status == "partial"
    assert report.model_status == "failed"
    assert report.risk.source == "commit_analyzer"
    assert {gap.code for gap in report.gaps} == {"MODEL_ASSESSMENT_FAILED"}
    assert all(item.location.side == "base" for item in report.changes[0].changed_symbols)
    assert any(path.related.name == "Caller.call()" for path in report.direct_dependencies)
    assert all(route.decision == "not_assessed" for route in report.routes)


def test_context_reports_java_overloads_it_cannot_disambiguate(repo, resolve_context):
    source = """class Example {
    static int lookup(int key) { return %d; }
    static int lookup(String key) { return 7; }
    int caller() { return lookup(42); }
}
"""
    commit(repo, {"Example.java": source % 1})
    commit(repo, {"Example.java": source % 2})
    analyzer = CommitAnalyzer(repo)
    report = resolve_context(
        analyzer.analyze_latest(),
        analyzer.git_client,
        analyzer.config.analysis.exclusions,
        lambda _prompt, payload, _schema: model_result(payload),
    )
    assert report.status == "partial"
    assert {(gap.side, gap.path, gap.line) for gap in report.gaps} == {
        ("base", "Example.java", 4),
        ("target", "Example.java", 4),
    }
    assert {gap.code for gap in report.gaps} == {"AMBIGUOUS_METHOD_TARGET"}
    assert not any(path.related.name == "Example.caller()" for path in report.direct_dependencies)


def test_context_byte_limit_and_unsupported_source_are_explicit(repo, resolve_context):
    long_comment = "é" * 450
    methods = "\n\n\n".join(f"    int f{i}() {{ return %d; }} // {long_comment}" for i in range(24))
    source = f"class Many {{\n{methods}\n}}\n"
    commit(repo, {"Many.java": source % tuple([1] * 24), "README.md": "No Java here."})
    commit(
        repo,
        {
            "Many.java": source % tuple([2] * 24),
            "README.md": "PRIVATE_UNSUPPORTED_SOURCE",
            "excluded/Protected.java": (
                'class Protected { String marker = "PRIVATE_EXCLUDED_SOURCE"; }\n'
            ),
        },
    )
    analyzer = CommitAnalyzer(repo)
    payloads = []

    def assess(_prompt, payload, _schema):
        payloads.append(payload)
        return model_result(payload)

    report = resolve_context(
        analyzer.analyze_latest(),
        analyzer.git_client,
        ExclusionSettings(directories=["excluded"]),
        assess,
    )
    assert report.status == "partial"
    assert {"SOURCE_UNSUPPORTED", "EXCLUDED_PATH", "MODEL_INPUT_BUDGET"} <= {
        gap.code for gap in report.gaps
    }
    assert len(payloads) == 1
    assert 15_000 <= len(payloads[0].encode()) <= 16_000
    assert "PRIVATE_UNSUPPORTED_SOURCE" not in payloads[0]
    assert "PRIVATE_EXCLUDED_SOURCE" not in payloads[0]
    assert "Protected.java" not in payloads[0]
    sent = json.loads(payloads[0])
    assert sent["dependency_paths"]
    assert set(report.model_evidence_ids) == {
        item["id"] for group in ("changes", "snippets", "dependency_paths") for item in sent[group]
    }
