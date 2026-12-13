import stat
from pathlib import Path

import pytest

from autofix import gradle
from autofix.contracts import TestCounts
from autofix.proc import ToolError

SUITE = """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.example.{cls}" tests="{n}">
{cases}
</testsuite>
"""


def junit(cls, passed=0, failed=(), errors=(), skipped=0):
    cases = [f'<testcase name="ok{i}" classname="com.example.{cls}"/>' for i in range(passed)]
    cases += [f'<testcase name="{n}" classname="com.example.{cls}"><failure message="x"/></testcase>' for n in failed]
    cases += [f'<testcase name="{n}" classname="com.example.{cls}"><error message="x"/></testcase>' for n in errors]
    cases += [f'<testcase name="skip{i}" classname="com.example.{cls}"><skipped/></testcase>' for i in range(skipped)]
    return SUITE.format(cls=cls, n=len(cases), cases="\n".join(cases))


def test_reads_counts_and_failing_names(tmp_path):
    (tmp_path / "TEST-A.xml").write_text(junit("ATest", passed=3, failed=["rendersText"]))
    (tmp_path / "TEST-B.xml").write_text(junit("BTest", passed=1, errors=["boom"], skipped=2))
    tests, failing = gradle.read_test_results(tmp_path)
    assert tests == TestCounts(total=8, failed=2, skipped=2)
    assert failing == ["ATest.rendersText", "BTest.boom"]


def test_no_results_counts_zero(tmp_path):
    assert gradle.read_test_results(tmp_path / "missing") == (TestCounts(0, 0, 0), [])


def test_unreadable_results_are_a_tool_error(tmp_path):
    (tmp_path / "TEST-A.xml").write_text("<testsuite")
    with pytest.raises(ToolError):
        gradle.read_test_results(tmp_path)


def fake_gradlew(repo: Path, xml: str | None, exit_code: int = 0, output: str = "BUILD"):
    """A gradlew that writes one JUnit file (or none) and exits with `exit_code`."""
    write = ""
    if xml is not None:
        write = f"mkdir -p build/test-results/test\ncat > build/test-results/test/TEST-x.xml <<'XML'\n{xml}\nXML\n"
    script = repo / "gradlew"
    script.write_text(f"#!/bin/sh\n{write}printf '%s\\n' line1 line2 {output}\nexit {exit_code}\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_build_collects_results(tmp_path):
    fake_gradlew(tmp_path, junit("ATest", passed=2, failed=["f"]), exit_code=1, output="FAILED")
    result = gradle.build(tmp_path)
    assert not result.ok and result.exit_code == 1
    assert result.tests == TestCounts(3, 1, 0) and result.failing_tests == ["ATest.f"]
    assert result.log_tail.endswith("FAILED")


def test_build_deletes_stale_results(tmp_path):
    stale = tmp_path / "build/test-results/test"
    stale.mkdir(parents=True)
    (stale / "TEST-old.xml").write_text(junit("OldTest", passed=5))
    fake_gradlew(tmp_path, xml=None)  # e.g. a disabled test task: writes nothing
    result = gradle.build(tmp_path)
    assert result.ok and result.tests.total == 0


def test_log_tail_keeps_last_lines(tmp_path):
    fake_gradlew(tmp_path, xml=None, output=" ".join(f"l{i}" for i in range(300)))
    assert gradle.build(tmp_path).log_tail.splitlines() == [f"l{i}" for i in range(150, 300)]


def test_build_timeout_is_a_tool_error(tmp_path):
    script = tmp_path / "gradlew"
    script.write_text("#!/bin/sh\nsleep 5\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    with pytest.raises(ToolError, match="timed out"):
        gradle.build(tmp_path, timeout=0.5)


def test_locked_versions():
    from autofix.gradle import locked_versions
    text = """# This is a Gradle generated file for dependency locking.
org.apache.commons:commons-text:1.10.0=compileClasspath,runtimeClasspath
org.apache.commons:commons-text-extra:2.0=runtimeClasspath
org.apache.tomcat.embed:tomcat-embed-core:11.0.9=runtimeClasspath
org.apache.tomcat.embed:tomcat-embed-core:10.1.2=testRuntimeClasspath
empty=annotationProcessor
"""
    assert locked_versions(text, "org.apache.commons:commons-text") == ["1.10.0"]
    assert locked_versions(text, "org.apache.tomcat.embed:tomcat-embed-core") == ["10.1.2", "11.0.9"]
    assert locked_versions(text, "log4j:log4j") == []
