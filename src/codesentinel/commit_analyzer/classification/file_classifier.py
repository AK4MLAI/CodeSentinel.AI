import re
from pathlib import PurePosixPath

from codesentinel.commit_analyzer.models.commit_analysis import FileClassification
from codesentinel.commit_analyzer.models.file_change import FileChange


class FileClassifier:
    """Classify changed files using deterministic path and content rules."""

    LANGUAGE_BY_EXTENSION = {
        ".c": "C",
        ".cc": "C++",
        ".cpp": "C++",
        ".cs": "C#",
        ".css": "CSS",
        ".go": "Go",
        ".h": "C/C++",
        ".hpp": "C++",
        ".html": "HTML",
        ".java": "Java",
        ".js": "JavaScript",
        ".json": "JSON",
        ".jsx": "JavaScript",
        ".kt": "Kotlin",
        ".kts": "Kotlin",
        ".md": "Markdown",
        ".php": "PHP",
        ".py": "Python",
        ".pyi": "Python",
        ".r": "R",
        ".rb": "Ruby",
        ".rs": "Rust",
        ".rst": "reStructuredText",
        ".scala": "Scala",
        ".sh": "Shell",
        ".sql": "SQL",
        ".swift": "Swift",
        ".toml": "TOML",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".xml": "XML",
        ".yaml": "YAML",
        ".yml": "YAML",
    }

    LANGUAGE_BY_FILENAME = {
        ".gitignore": "Git ignore",
        "cmakelists.txt": "CMake",
        "dockerfile": "Dockerfile",
        "gemfile": "Ruby",
        "gnumakefile": "Make",
        "jenkinsfile": "Groovy",
        "makefile": "Make",
        "podfile": "Ruby",
        "procfile": "Procfile",
        "rakefile": "Ruby",
        "requirements.txt": "Requirements",
    }

    DEPENDENCY_FILENAMES = {
        "cargo.lock",
        "cargo.toml",
        "composer.json",
        "composer.lock",
        "gemfile",
        "gemfile.lock",
        "go.mod",
        "go.sum",
        "package-lock.json",
        "package.json",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "pyproject.toml",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
        "yarn.lock",
    }

    BUILD_CI_FILENAMES = {
        "cmakelists.txt",
        "dockerfile",
        "gnumakefile",
        "jenkinsfile",
        "makefile",
        "procfile",
    }

    DOCUMENTATION_FILENAMES = {
        "changelog.md",
        "code_of_conduct.md",
        "contributing.md",
        "license",
        "license.md",
        "readme",
        "readme.md",
    }

    CONFIG_FILENAMES = {
        ".env",
        ".gitignore",
        ".pre-commit-config.yaml",
        "docker-compose.yaml",
        "docker-compose.yml",
        "pytest.ini",
        "tox.ini",
    }

    SOURCE_LANGUAGES = {
        "C",
        "C#",
        "C++",
        "Go",
        "Java",
        "JavaScript",
        "Kotlin",
        "PHP",
        "Python",
        "R",
        "Ruby",
        "Rust",
        "Scala",
        "Swift",
        "TypeScript",
    }

    def classify(self, change: FileChange) -> FileClassification:
        """Classify a single file change without consulting an LLM."""

        path = change.path.replace("\\", "/")
        path_object = PurePosixPath(path)
        parts = tuple(part.lower() for part in path_object.parts)
        filename = path_object.name.lower()
        suffix = path_object.suffix.lower()
        language = self._detect_language(filename, suffix)
        content = (change.new_content or change.old_content or "")[:4096].lower()

        is_binary = change.is_binary
        is_generated = self._is_generated(parts, filename, content)
        is_test = self._is_test(parts, filename)
        is_migration = self._is_migration(parts, filename)
        is_dependency = filename in self.DEPENDENCY_FILENAMES
        is_build_ci = self._is_build_ci(parts, filename)
        is_documentation = self._is_documentation(parts, filename, suffix)
        is_config = self._is_config(parts, filename, suffix)

        categories: list[str] = []
        if language in self.SOURCE_LANGUAGES:
            categories.append("source")
        if is_test:
            categories.append("test")
        if is_config:
            categories.append("config")
        if is_documentation:
            categories.append("documentation")
        if is_dependency:
            categories.append("dependency_manifest")
        if is_build_ci:
            categories.append("build_ci")
        if is_migration:
            categories.append("migration")
        if is_generated:
            categories.append("generated")
        if is_binary:
            categories.append("binary")

        return FileClassification(
            path=change.path,
            language=None if is_binary else language,
            file_type=self._primary_type(
                is_binary=is_binary,
                is_generated=is_generated,
                is_test=is_test,
                is_migration=is_migration,
                is_dependency=is_dependency,
                is_build_ci=is_build_ci,
                is_documentation=is_documentation,
                is_config=is_config,
                is_source=language in self.SOURCE_LANGUAGES,
            ),
            categories=categories,
            frameworks=self._detect_frameworks(filename, content),
        )

    def classify_all(self, changes: list[FileChange]) -> list[FileClassification]:
        """Classify every change in its existing deterministic Git order."""

        return [self.classify(change) for change in changes]

    def _detect_language(self, filename: str, suffix: str) -> str | None:
        return self.LANGUAGE_BY_FILENAME.get(filename) or self.LANGUAGE_BY_EXTENSION.get(suffix)

    @staticmethod
    def _is_test(parts: tuple[str, ...], filename: str) -> bool:
        return (
            any(part in {"test", "tests", "__tests__"} for part in parts)
            or filename == "conftest.py"
            or filename.startswith("test_")
            or filename.endswith("_test.py")
            or ".test." in filename
            or ".spec." in filename
        )

    @staticmethod
    def _is_migration(parts: tuple[str, ...], filename: str) -> bool:
        return any(part in {"migration", "migrations", "migrate"} for part in parts) or bool(
            re.match(r"v\d+__.+\.sql$", filename)
        )

    def _is_build_ci(self, parts: tuple[str, ...], filename: str) -> bool:
        return (
            filename in self.BUILD_CI_FILENAMES
            or parts[:2] == (".github", "workflows")
            or ".gitlab-ci.yml" in parts
            or ".circleci" in parts
        )

    def _is_documentation(self, parts: tuple[str, ...], filename: str, suffix: str) -> bool:
        return (
            "docs" in parts
            or "documentation" in parts
            or filename in self.DOCUMENTATION_FILENAMES
            or suffix in {".md", ".rst", ".adoc"}
        )

    def _is_config(self, parts: tuple[str, ...], filename: str, suffix: str) -> bool:
        return (
            "config" in parts
            or filename in self.CONFIG_FILENAMES
            or suffix in {".cfg", ".conf", ".ini", ".properties", ".toml", ".yaml", ".yml"}
        )

    @staticmethod
    def _is_generated(parts: tuple[str, ...], filename: str, content: str) -> bool:
        return (
            any(part in {"generated", "gen"} for part in parts)
            or ".generated." in filename
            or filename.endswith(".designer.cs")
            or "@generated" in content
            or "do not edit" in content
            or "generated by" in content
        )

    @staticmethod
    def _primary_type(
        *,
        is_binary: bool,
        is_generated: bool,
        is_test: bool,
        is_migration: bool,
        is_dependency: bool,
        is_build_ci: bool,
        is_documentation: bool,
        is_config: bool,
        is_source: bool,
    ) -> str:
        if is_binary:
            return "binary"
        if is_generated:
            return "generated"
        if is_test:
            return "test"
        if is_migration:
            return "migration"
        if is_dependency:
            return "dependency_manifest"
        if is_build_ci:
            return "build_ci"
        if is_documentation:
            return "documentation"
        if is_config:
            return "config"
        if is_source:
            return "source"
        return "other"

    @staticmethod
    def _detect_frameworks(filename: str, content: str) -> list[str]:
        frameworks: set[str] = set()

        if filename == "conftest.py" or "pytest" in content:
            frameworks.add("pytest")
        if "django" in content:
            frameworks.add("Django")
        if "fastapi" in content:
            frameworks.add("FastAPI")
        if "flask" in content:
            frameworks.add("Flask")
        if "sqlalchemy" in content:
            frameworks.add("SQLAlchemy")
        if "react" in content:
            frameworks.add("React")
        if "next/" in content or filename.startswith("next.config."):
            frameworks.add("Next.js")
        if "express" in content:
            frameworks.add("Express")
        if "org.springframework" in content or "@springbootapplication" in content:
            frameworks.add("Spring")

        return sorted(frameworks)
