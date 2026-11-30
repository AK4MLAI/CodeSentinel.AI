import json
import re
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field

from codesentinel.commit_analyzer.models.file_change import FileChange, FileChangeStatus

_NAME = r"[@a-zA-Z0-9._/-]+"
_VERSION = r"[a-zA-Z0-9][a-zA-Z0-9._!+-]*"
_PIN = re.compile(rf"({_NAME})\s*==\s*({_VERSION})(?:\s*(?:;|#).*)?\Z")
_GRADLE = re.compile(rf"({_NAME}:{_NAME}):({_VERSION})=[\w,.-]*\Z")
_DEPENDENCY_FILES = {
    "build.gradle",
    "build.gradle.kts",
    "cargo.lock",
    "cargo.toml",
    "composer.json",
    "composer.lock",
    "go.mod",
    "go.sum",
    "gradle.lockfile",
    "package.json",
    "package-lock.json",
    "pipfile",
    "pipfile.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pom.xml",
    "pyproject.toml",
    "setup.cfg",
    "setup.py",
    "yarn.lock",
}


class Ecosystem(StrEnum):
    PYPI = "PyPI"
    NPM = "npm"
    MAVEN = "Maven"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


def _package_name(ecosystem: Ecosystem, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == Ecosystem.PYPI else name


class Advisory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^(?:CVE|GHSA|PYSEC|OSV)-[A-Za-z0-9-]+$", max_length=80)
    ecosystem: Ecosystem
    package: str = Field(pattern=rf"^{_NAME}(?::{_NAME})?$", max_length=240)
    affected_versions: set[str] = Field(min_length=1)
    severity: Severity


class AdvisorySnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_on: date
    ecosystems: set[Ecosystem] = Field(min_length=1)
    advisories: list[Advisory]

    def is_fresh(self) -> bool:
        age = (datetime.now(UTC).date() - self.generated_on).days
        return 0 <= age <= 30

    def index(self) -> dict[tuple[Ecosystem, str, str], list[Advisory]]:
        result: dict[tuple[Ecosystem, str, str], list[Advisory]] = {}
        for item in self.advisories:
            if item.ecosystem in self.ecosystems:
                for version in item.affected_versions:
                    key = (item.ecosystem, _package_name(item.ecosystem, item.package), version)
                    result.setdefault(key, []).append(item)
        return result


def is_dependency_file(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in _DEPENDENCY_FILES or (name.startswith("requirements") and name.endswith(".txt"))


def _ecosystem(path: str) -> Ecosystem | None:
    name = PurePosixPath(path).name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return Ecosystem.PYPI
    if name == "package-lock.json":
        return Ecosystem.NPM
    if name == "gradle.lockfile":
        return Ecosystem.MAVEN
    return None


def _entries(ecosystem: Ecosystem, text: str) -> tuple[set[tuple[str, str]], bool]:
    result: set[tuple[str, str]] = set()
    unresolved = False
    if ecosystem == Ecosystem.NPM:
        try:
            document = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            return set(), True
        packages = document.get("packages") if isinstance(document, dict) else None
        if not isinstance(packages, dict):
            return set(), True
        for path, entry in packages.items():
            if not path.startswith("node_modules/"):
                if path and "/node_modules/" not in path:
                    continue
            package = path.rsplit("node_modules/", 1)[-1]
            version = entry.get("version") if isinstance(entry, dict) else None
            if (
                isinstance(version, str)
                and re.fullmatch(_NAME, package)
                and re.fullmatch(
                    _VERSION,
                    version,
                )
            ):
                if entry.get("name", package) == package:
                    result.add((package, version))
                else:
                    unresolved = True
            else:
                unresolved = True
    else:
        pattern = _PIN if ecosystem == Ecosystem.PYPI else _GRADLE
        for line in text.splitlines():
            stripped = line.strip()
            if (
                not stripped
                or stripped.startswith("#")
                or (ecosystem == Ecosystem.MAVEN and stripped.startswith("empty="))
            ):
                continue
            match = pattern.fullmatch(stripped)
            if match:
                name, version = match.groups()
                result.add((_package_name(ecosystem, name), version))
            else:
                unresolved = True
    return result, unresolved


def added_versions(change: FileChange) -> tuple[Ecosystem | None, set[tuple[str, str]], str | None]:
    before_path = change.old_path or change.path
    ecosystem = _ecosystem(change.path)
    if (
        ecosystem is None
        or _ecosystem(before_path) != ecosystem
        or change.is_binary
        or change.is_submodule
        or change.diff_truncated
        or "120000" in {change.old_mode, change.new_mode}
    ):
        return None, set(), "This manifest does not supply supported, resolved versions."
    old, new = change.old_content, change.new_content
    if change.status in {FileChangeStatus.ADDED, FileChangeStatus.COPIED} and old is None:
        old = ""
    if change.status == FileChangeStatus.DELETED:
        return ecosystem, set(), None
    if old is None or new is None:
        return ecosystem, set(), "The dependency snapshots were not available."
    if new == old:
        return ecosystem, set(), None
    old_entries, old_unresolved = _entries(ecosystem, old) if old else (set(), False)
    new_entries, new_unresolved = _entries(ecosystem, new)
    if old_unresolved:
        return ecosystem, set(), "Base versions could not be resolved reliably."
    return (
        ecosystem,
        new_entries - old_entries,
        ("Some target versions could not be resolved." if new_unresolved else None),
    )
