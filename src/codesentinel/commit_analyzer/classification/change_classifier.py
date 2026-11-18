from pathlib import PurePosixPath

from codesentinel.commit_analyzer.models.commit_analysis import (
    ChangeCategory,
    ChangeClassification,
    ClassificationEvidence,
    FileChangeClassification,
    FileClassification,
)
from codesentinel.commit_analyzer.models.file_change import FileChange


class ChangeClassifier:
    """Classify file roles and commit intent with deterministic rules."""

    API_PATH_PARTS = {
        "api",
        "apis",
        "controller",
        "controllers",
        "endpoint",
        "endpoints",
        "route",
        "routes",
        "router",
        "routers",
    }
    AUTH_PATH_PARTS = {"auth", "authentication", "authorization", "permissions", "security"}
    DATABASE_PATH_PARTS = {"database", "databases", "db", "schema", "schemas"}
    INFRASTRUCTURE_PATH_PARTS = {
        "ansible",
        "helm",
        "infra",
        "infrastructure",
        "k8s",
        "kubernetes",
        "terraform",
    }

    def classify(
        self,
        change: FileChange,
        file_classification: FileClassification,
    ) -> FileChangeClassification:
        """Classify all applicable roles for a single changed file."""

        path = change.path.replace("\\", "/")
        path_object = PurePosixPath(path)
        parts = {part.lower() for part in path_object.parts}
        filename = path_object.name.lower()
        content = (change.new_content or change.old_content or "")[:4096].lower()
        categories = set(file_classification.categories)
        roles: list[ChangeClassification] = []

        def add(category: ChangeCategory, rule: str, message: str) -> None:
            roles.append(
                ChangeClassification(
                    category=category,
                    affected_paths=[change.path],
                    evidence=[
                        ClassificationEvidence(
                            rule=rule,
                            message=message,
                            path=change.path,
                        )
                    ],
                    confidence=1.0,
                )
            )

        if "source" in categories and "generated" not in categories and "test" not in categories:
            add(
                ChangeCategory.BUSINESS_LOGIC,
                "source_file",
                "The file is classified as application source code.",
            )

        if self._is_api(parts, filename, content):
            add(
                ChangeCategory.API_INTERFACE,
                "api_path_or_signature",
                "The path, filename, or source contains an API/interface indicator.",
            )

        if self._is_database(parts, categories, content):
            add(
                ChangeCategory.DATABASE,
                "database_path_or_signature",
                "The path, file category, or source contains a database/schema indicator.",
            )

        if self._is_authentication_security(parts, content):
            add(
                ChangeCategory.AUTHENTICATION_SECURITY,
                "security_path_or_signature",
                "The path or source contains an authentication/security indicator.",
            )

        if self._is_configuration_infrastructure(parts, categories, filename):
            add(
                ChangeCategory.CONFIGURATION_INFRASTRUCTURE,
                "configuration_or_infrastructure",
                "The file is configuration or is located in an infrastructure area.",
            )

        if "dependency_manifest" in categories:
            add(
                ChangeCategory.DEPENDENCY_CHANGE,
                "dependency_manifest",
                "The file is a dependency manifest or lock file.",
            )

        if "test" in categories:
            add(ChangeCategory.TESTS, "test_file", "The file is classified as a test file.")

        if "documentation" in categories:
            add(
                ChangeCategory.DOCUMENTATION,
                "documentation_file",
                "The file is classified as documentation.",
            )

        if "build_ci" in categories:
            add(ChangeCategory.BUILD_CI, "build_ci_file", "The file is build or CI configuration.")

        return FileChangeClassification(path=change.path, classifications=roles)

    def classify_all(
        self,
        changes: list[FileChange],
        file_classifications: list[FileClassification],
    ) -> list[FileChangeClassification]:
        """Classify each changed file in the Git-provided order."""

        classifications_by_path = {
            classification.path: classification for classification in file_classifications
        }
        return [self.classify(change, classifications_by_path[change.path]) for change in changes]

    @staticmethod
    def aggregate(
        file_change_classifications: list[FileChangeClassification],
    ) -> list[ChangeClassification]:
        """Aggregate file roles into evidence-backed commit-level intents."""

        grouped: dict[ChangeCategory, list[ChangeClassification]] = {}
        for file_result in file_change_classifications:
            for classification in file_result.classifications:
                grouped.setdefault(classification.category, []).append(classification)

        return [
            ChangeClassification(
                category=category,
                affected_paths=[
                    path
                    for classification in classifications
                    for path in classification.affected_paths
                ],
                evidence=[
                    item for classification in classifications for item in classification.evidence
                ],
                confidence=1.0,
            )
            for category, classifications in grouped.items()
        ]

    def _is_api(self, parts: set[str], filename: str, content: str) -> bool:
        return (
            bool(parts & self.API_PATH_PARTS)
            or any(token in filename for token in ("api", "controller", "route", "router"))
            or "@app.route" in content
            or "@router." in content
            or "@restcontroller" in content
            or "@requestmapping" in content
        )

    def _is_database(self, parts: set[str], categories: set[str], content: str) -> bool:
        return (
            "migration" in categories
            or bool(parts & self.DATABASE_PATH_PARTS)
            or any(
                signature in content
                for signature in (
                    "create table",
                    "alter table",
                    "drop table",
                    "sqlalchemy",
                    "@entity",
                )
            )
        )

    def _is_authentication_security(self, parts: set[str], content: str) -> bool:
        return bool(parts & self.AUTH_PATH_PARTS) or any(
            signature in content
            for signature in (
                "authenticate",
                "authorization",
                "bcrypt",
                "jwt",
                "oauth",
                "password",
                "permission",
                "token",
            )
        )

    def _is_configuration_infrastructure(
        self,
        parts: set[str],
        categories: set[str],
        filename: str,
    ) -> bool:
        return (
            "config" in categories
            or bool(parts & self.INFRASTRUCTURE_PATH_PARTS)
            or filename.endswith((".tf", ".tfvars"))
        )
