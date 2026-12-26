"""proc.run: a command that can't start or finish is a ToolError (exit code 2)."""

import sys

import pytest

from autofix.proc import ToolError, run


def test_missing_tool_is_a_tool_error(tmp_path):
    with pytest.raises(ToolError, match="no-such-tool"):
        run(["no-such-tool"], cwd=tmp_path, timeout=10)


def test_tool_that_is_not_executable_is_a_tool_error(tmp_path):
    tool = tmp_path / "gradlew"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o644)
    with pytest.raises(ToolError, match="gradlew"):
        run([str(tool)], cwd=tmp_path, timeout=10)


def test_timeout_is_a_tool_error(tmp_path):
    with pytest.raises(ToolError, match="timed out"):
        run([sys.executable, "-c", "import time; time.sleep(30)"], cwd=tmp_path, timeout=0.5)


def test_failing_command_is_returned_to_the_caller(tmp_path):
    result = run([sys.executable, "-c", "print('out'); raise SystemExit(3)"], cwd=tmp_path, timeout=10)
    assert (result.returncode, result.output.strip()) == (3, "out")
