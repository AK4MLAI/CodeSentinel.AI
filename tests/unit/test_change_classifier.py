from codesentinel.commit_analyzer.classification.change_classifier import ChangeClassifier
from codesentinel.commit_analyzer.classification.file_classifier import FileClassifier
from codesentinel.commit_analyzer.models.commit_analysis import ChangeCategory
from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus


def classify(path: str, content: str):
    change = FileChange(
        path=path,
        status=FileChangeStatus.MODIFIED,
        new_content=content,
    )
    return change, FileClassifier().classify(change)


def test_classifies_multiple_roles_for_an_api_authentication_file():
    change, file_classification = classify(
        "src/api/auth/routes.py",
        "from fastapi import APIRouter\n\n@router.get('/profile')\ndef profile(token: str): pass\n",
    )

    result = ChangeClassifier().classify(change, file_classification)

    assert [item.category for item in result.classifications] == [
        ChangeCategory.BUSINESS_LOGIC,
        ChangeCategory.API_INTERFACE,
        ChangeCategory.AUTHENTICATION_SECURITY,
    ]
    assert result.classifications[1].evidence[0].rule == "api_path_or_signature"
    assert result.classifications[1].evidence[0].path == "src/api/auth/routes.py"


def test_classifies_database_configuration_dependencies_and_build_roles():
    classifier = ChangeClassifier()
    changes_and_classifications = [
        classify("db/migrations/V1__users.sql", "CREATE TABLE users (id INT);"),
        classify("pyproject.toml", "[project]\nname = 'example'\n"),
        classify(".github/workflows/ci.yaml", "name: CI\n"),
        classify("tests/test_service.py", "def test_service(): pass\n"),
        classify("docs/README.md", "# Readme\n"),
    ]

    file_results = [
        classifier.classify(change, file_classification)
        for change, file_classification in changes_and_classifications
    ]
    aggregate = classifier.aggregate(file_results)

    assert [item.category for item in file_results[0].classifications] == [ChangeCategory.DATABASE]
    assert [item.category for item in file_results[1].classifications] == [
        ChangeCategory.CONFIGURATION_INFRASTRUCTURE,
        ChangeCategory.DEPENDENCY_CHANGE,
    ]
    assert [item.category for item in file_results[2].classifications] == [
        ChangeCategory.CONFIGURATION_INFRASTRUCTURE,
        ChangeCategory.BUILD_CI,
    ]
    assert file_results[3].classifications[0].category == ChangeCategory.TESTS
    assert file_results[4].classifications[0].category == ChangeCategory.DOCUMENTATION
    assert {item.category for item in aggregate} == {
        ChangeCategory.DATABASE,
        ChangeCategory.CONFIGURATION_INFRASTRUCTURE,
        ChangeCategory.DEPENDENCY_CHANGE,
        ChangeCategory.BUILD_CI,
        ChangeCategory.TESTS,
        ChangeCategory.DOCUMENTATION,
    }
