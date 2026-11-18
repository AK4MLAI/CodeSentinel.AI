from codesentinel.commit_analyzer.analysis.risk_assessor import RiskAssessor
from codesentinel.commit_analyzer.analysis.statistics_calculator import StatisticsCalculator
from codesentinel.commit_analyzer.classification.change_classifier import ChangeClassifier
from codesentinel.commit_analyzer.classification.file_classifier import FileClassifier
from codesentinel.commit_analyzer.models.commit_analysis import RiskLevel
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


def make_change(
    path: str,
    status: FileChangeStatus = FileChangeStatus.MODIFIED,
    *,
    content: str = "",
    additions: int = 1,
    deletions: int = 0,
    is_binary: bool = False,
    old_mode: str | None = None,
    new_mode: str | None = None,
) -> FileChange:
    return FileChange(
        path=path,
        status=status,
        new_content=content or None,
        additions=additions,
        deletions=deletions,
        is_binary=is_binary,
        old_mode=old_mode,
        new_mode=new_mode,
    )


def assess(changes: list[FileChange]):
    file_classifier = FileClassifier()
    change_classifier = ChangeClassifier()
    file_classifications = file_classifier.classify_all(changes)
    file_change_classifications = change_classifier.classify_all(changes, file_classifications)
    statistics = StatisticsCalculator().calculate(changes, file_classifications)
    return RiskAssessor().assess(
        changes,
        file_classifications,
        file_change_classifications,
        statistics,
    )


def test_assesses_objective_high_risk_review_signals():
    assessment = assess(
        [
            make_change("src/api/auth/routes.py", content="def profile(token): pass"),
            make_change(".env", content="API_KEY=example-value"),
            make_change("db/migrations/V1__users.sql", content="CREATE TABLE users (id INT);"),
            make_change("pyproject.toml", content="[project]"),
            make_change(".github/workflows/ci.yaml", content="name: CI"),
            make_change("infra/main.tf", content='resource "x" "y" {}'),
            make_change("tests/test_legacy.py", FileChangeStatus.DELETED, additions=0, deletions=3),
            make_change("assets/logo.png", is_binary=True),
            make_change("vendor/shared", old_mode="160000", new_mode="160000"),
        ]
    )

    indicators = {indicator.code: indicator for indicator in assessment.indicators}

    assert assessment.overall_level == RiskLevel.HIGH
    assert set(indicators) == {
        "AUTHENTICATION_SECURITY_CHANGE",
        "POTENTIAL_SECRET_MATERIAL",
        "CONFIGURATION_CHANGE",
        "DATABASE_MIGRATION_CHANGE",
        "DEPENDENCY_CHANGE",
        "BUILD_CI_CHANGE",
        "INFRASTRUCTURE_CHANGE",
        "BINARY_FILE_CHANGE",
        "DELETED_TEST",
        "SUBMODULE_UPDATE",
    }
    assert indicators["POTENTIAL_SECRET_MATERIAL"].affected_paths == [".env"]
    assert "example-value" not in indicators["POTENTIAL_SECRET_MATERIAL"].message
    assert assessment.summary.startswith("Overall risk is HIGH")


def test_assesses_large_changes_and_low_risk_when_no_signal_matches():
    large_assessment = assess([make_change("src/service.py", additions=500)])
    low_assessment = assess([make_change("notes.txt")])

    large_indicator = next(
        indicator
        for indicator in large_assessment.indicators
        if indicator.code == "LARGE_CHANGESET"
    )
    assert large_indicator.level == RiskLevel.MEDIUM
    assert large_assessment.overall_level == RiskLevel.MEDIUM
    assert low_assessment.overall_level == RiskLevel.LOW
    assert low_assessment.indicators == []
