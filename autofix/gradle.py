"""Gradle: build and test a service, read its JUnit XML results."""

from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from autofix.contracts import TestCounts
from autofix.proc import ToolError, run, tail

BUILD_TIMEOUT = 20 * 60
LOG_TAIL_LINES = 150
TEST_RESULTS = Path("build/test-results/test")


@dataclass
class BuildResult:
    exit_code: int
    tests: TestCounts
    failing_tests: list[str]
    log_tail: str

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
    total = failed = skipped = 0
    failing: list[str] = []
    for path in sorted(Path(directory).glob("*.xml")):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError as e:
            raise ToolError(f"{path}: unreadable test results: {e}") from e
        for case in root.iter("testcase"):
            total += 1
            if case.find("failure") is not None or case.find("error") is not None:
                failed += 1
                cls = case.get("classname", "").rsplit(".", 1)[-1]
                failing.append(f"{cls}.{case.get('name', '')}")
            elif case.find("skipped") is not None:
                skipped += 1
    return TestCounts(total=total, failed=failed, skipped=skipped), failing
