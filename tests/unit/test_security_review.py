import json
from datetime import UTC, datetime, timedelta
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
from codesentinel.security_dependencies import AdvisorySnapshot


def _change(path, old, new, *, old_path=None):
    diff = "\n".join(unified_diff(old.splitlines(), new.splitlines(), lineterm=""))
    return FileChange(
        path=path,
        old_path=old_path,
        status=FileChangeStatus.MODIFIED,
        hunks=DiffCollector.parse_hunks(diff),
        old_content=old,
        new_content=new,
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


def _advisories(age=0):
    return AdvisorySnapshot.model_validate(
        {
            "generated_on": (datetime.now(UTC).date() - timedelta(days=age)).isoformat(),
            "ecosystems": ["PyPI", "Maven", "npm"],
            "advisories": [
                {
                    "id": "OSV-fixture-py",
                    "ecosystem": "PyPI",
                    "package": "Example_Util",
                    "affected_versions": ["2.0"],
                    "severity": "HIGH",
                },
                {
                    "id": "OSV-fixture-java",
                    "ecosystem": "Maven",
                    "package": "example:tool",
                    "affected_versions": ["2.0"],
                    "severity": "MEDIUM",
                },
                {
                    "id": "OSV-fixture-js",
                    "ecosystem": "npm",
                    "package": "@fixture/tool",
                    "affected_versions": ["2.0"],
                    "severity": "LOW",
                },
            ],
        }
    )


def test_security_cli_masks_evidence_and_logs_only_metadata(tmp_path, monkeypatch):
    httpx = pytest.importorskip("httpx")
    old = (
        "def lookup(request):\n"
        "    require_access(request)\n"
        "    return fetch_record('private-contact@example.test')\n"
    )
    new = old.replace("    require_access(request)\n", "")
    code = _change("api/new_handler.py", old, new, old_path="api/old_handler.py")
    secret = "ghp_" + "Z" * 36
    credentials = _change("config.py", "", f'access_token = "{secret}"')
    personal_data = _change("records.csv", "", "FixturePrivateName,private@example.test")
    analysis = _analysis(code, credentials, personal_data)
    source = tmp_path / "input.json"
    source.write_text(analysis.to_json(), encoding="utf-8-sig")
    trace = tmp_path / "logs" / "security.jsonl"
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        content = body["messages"][1]["content"]
        assert request.url.host == "127.0.0.1"
        assert all(
            value not in content for value in (secret, "example.test", "api/", "FixturePrivateName")
        )
        assert "require_access" in content and "<literal>" in content
        assert "tools" not in body
        return httpx.Response(
            200,
            json={
                "done": True,
                "message": {
                    "content": json.dumps(
                        {
                            "findings": [
                                {
                                    "category": "authorization",
                                    "severity": "HIGH",
                                    "side": "base",
                                    "line": 2,
                                },
                                {
                                    "category": "ssrf",
                                    "severity": "LOW",
                                    "side": "target",
                                    "line": 2,
                                },
                                {
                                    "category": "dependency_vulnerability",
                                    "severity": "HIGH",
                                    "side": "base",
                                    "line": 2,
                                },
                            ],
                            "needs_context": False,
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
            "security",
            str(source),
            "--model",
            "local-model",
            "--trace",
            str(trace),
        ],
    )
    assert result.exit_code == 1, (result.stderr, result.exception)
    report = json.loads(result.stdout)
    assert report["status"] == "partial"
    assert len(requests) == 1
    assert secret not in result.stdout
    assert [(f["source"], f["category"], f["path"], f["line"]) for f in report["findings"]] == [
        ("model", "authorization", "api/old_handler.py", 2),
        ("secret_scan", "secrets", "config.py", 1),
    ]
    assert {gap["code"] for gap in report["gaps"]} == {
        "SENSITIVE_EVIDENCE",
        "INVALID_FINDING_EVIDENCE",
        "SOURCE_UNSUPPORTED",
    }
    request, response = map(json.loads, trace.read_text(encoding="utf-8").splitlines())
    assert request.keys() == {"event", "batch", "bytes", "changed_lines"}
    assert response == {"event": "response", "batch": 1, "status": "validated", "accepted": 1}


def test_dependency_advisories_match_only_new_pinned_versions_without_model_calls():
    pytest.importorskip("httpx")
    from codesentinel.security_review import review_security

    def lock(version):
        return json.dumps({"packages": {"node_modules/@fixture/tool": {"version": version}}})

    changes = _analysis(
        _change("requirements.txt", "Example.Util==1.0", "Example.Util==2.0\nranged>=3"),
        _change("gradle.lockfile", "example:tool:1.0=runtime", "example:tool:2.0=runtime"),
        _change("package-lock.json", lock("1.0"), lock("2.0")),
        _change("backend/requirements.txt", "Example.Util==2.0", "example-util==2.0"),
        _change("build.gradle.kts", "oldVersionRange", "newVersionRange"),
    )

    def no_review(*_args):
        pytest.fail("Dependency snippets must not be sent to the model.")

    report = review_security(changes, no_review, advisories=_advisories())
    assert report.status == "partial"
    assert [(item.advisory_id, item.version) for item in report.findings] == [
        ("OSV-fixture-py", "2.0"),
        ("OSV-fixture-java", "2.0"),
        ("OSV-fixture-js", "2.0"),
    ]
    assert {(gap.code, gap.path) for gap in report.gaps} == {
        ("DEPENDENCY_VERSIONS_UNRESOLVED", "requirements.txt"),
        ("DEPENDENCY_VERSIONS_UNRESOLVED", "build.gradle.kts"),
    }
    stale = review_security(changes, no_review, advisories=_advisories(age=31))
    assert not stale.findings
    assert sum(gap.code == "ADVISORY_COVERAGE_UNAVAILABLE" for gap in stale.gaps) == 3


def test_security_reports_oversized_hunks_and_rejects_free_text_from_model():
    pytest.importorskip("httpx")
    from codesentinel.security_review import review_security

    changes = _analysis(
        _change("large.py", "", "é " * 4000),
        _change("small.py", "", "check_access()"),
    )

    def review(_prompt, payload, _schema):
        assert "check_access()" in payload
        return json.dumps({"findings": [], "needs_context": False, "unrequested": "private text"})

    report = review_security(changes, review)
    assert report.status == "failed"
    assert not report.findings
    assert {gap.code for gap in report.gaps} == {"REVIEW_INPUT_BUDGET", "INVALID_REVIEW_RESPONSE"}
    assert "private text" not in report.model_dump_json()
