"""Gradle: build and test a service, read its test results, versions and lockfile."""

from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from autofix.contracts import TestCounts
from autofix.proc import ToolError, run, tail
from autofix.trivy import version_key

BUILD_TIMEOUT = 20 * 60  # seconds
VERSION_TIMEOUT = 10 * 60  # the first ./gradlew call may download Gradle
LOG_TAIL_LINES = 150
TEST_RESULTS = "build/test-results/test"
LOCKFILE = "gradle.lockfile"


@dataclass
class BuildResult:
    exit_code: int
    tests: TestCounts
    failing_tests: list[str]
    log_tail: str  # the last lines of its output

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


def build(repo: str | Path, *, timeout: float = BUILD_TIMEOUT) -> BuildResult:
    """Run `./gradlew build` and collect the test results it wrote.

    Old results are deleted first: a disabled or filtered test task must not
    be credited with the tests of an earlier run.
    """
    results = Path(repo) / TEST_RESULTS
    shutil.rmtree(results, ignore_errors=True)
    completed = run(["./gradlew", "build", "--no-daemon", "--console=plain"], cwd=repo, timeout=timeout)
    tests, failing = read_test_results(results)
    return BuildResult(completed.returncode, tests, failing, tail(completed.output, LOG_TAIL_LINES))


def read_test_results(directory: str | Path) -> tuple[TestCounts, list[str]]:
    """Count test cases in JUnit XML files; failing names are `Class.method`."""
    total = skipped = 0
    failing: list[str] = []
    for path in sorted(Path(directory).glob("*.xml")):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError as e:
            raise ToolError(f"{path}: unreadable test results: {e}") from e
        for case in root.iter("testcase"):
            total += 1
            if case.find("failure") is not None or case.find("error") is not None:
                class_name = case.get("classname", "").split(".")[-1]  # without the package
                failing.append(f"{class_name}.{case.get('name', '')}")
            elif case.find("skipped") is not None:
                skipped += 1
    return TestCounts(total=total, failed=len(failing), skipped=skipped), failing


def versions(repo: str | Path) -> tuple[str, str]:
    """(Gradle version, Java version) that `./gradlew --version` reports."""
    result = run(["./gradlew", "--version", "--no-daemon"], cwd=repo, timeout=VERSION_TIMEOUT)
    if result.returncode != 0:
        raise ToolError(f"./gradlew --version failed: {tail(result.output, 20)}")
    return parse_versions(result.output)


def parse_versions(output: str) -> tuple[str, str]:
    """(Gradle version, Java version) from the output of `./gradlew --version`."""
    gradle = re.search(r"^Gradle (\S+)", output, re.MULTILINE)
    # Gradle 9 prints "Launcher JVM:  21.0.9 (...)"; older releases print "JVM:  21.0.9 (...)".
    java = re.search(r"^(?:Launcher )?JVM:\s+(\S+)", output, re.MULTILINE)
    if not gradle or not java:
        raise ToolError("./gradlew --version: Gradle or JVM version missing from output")
    return gradle.group(1), java.group(1)


def locked_versions(lockfile_text: str, package: str) -> list[str]:
    """Versions of `group:artifact` in a gradle.lockfile, lowest first.

    Lines look like `org.apache.commons:commons-text:1.10.0=compileClasspath,...`.
    """
    prefix = f"{package}:"
    found = {
        line.removeprefix(prefix).split("=")[0]
        for line in lockfile_text.splitlines()
        if line.startswith(prefix)
    }
    return sorted(found, key=version_key)


def read_locked_versions(repo: str | Path, package: str) -> list[str]:
    """`locked_versions` for the lockfile in `repo`."""
    path = Path(repo) / LOCKFILE
    try:
        return locked_versions(path.read_text(encoding="utf-8"), package)
    except OSError as e:
        raise ToolError(f"{path}: {e}") from e
