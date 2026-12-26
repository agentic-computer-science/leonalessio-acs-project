"""Running external tools: argument lists, a timeout, captured output."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


class ToolError(RuntimeError):
    """A tool couldn't run or didn't finish (exit code 2: tool error)."""


@dataclass
class Completed:
    """What a finished command returned."""

    returncode: int
    output: str  # stdout, plus stderr when merge_stderr=True
    stderr: str  # empty when merge_stderr=True


def run(
    args: list[str],
    *,
    cwd: str | Path,
    timeout: float,
    merge_stderr: bool = True,
    input: str = "",
    env: dict[str, str] | None = None,
) -> Completed:
    """Run a command; raises ToolError if it can't start or times out.

    A non-zero exit code is not an error here: the caller decides what it means.
    `input` is sent to the command's stdin. `env` replaces the whole environment
    when given; it is never logged.
    """
    log(f"$ {' '.join(args)}  (in {cwd})")
    try:
        result = subprocess.run(
            args,
            cwd=cwd,
            timeout=timeout,
            input=input,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            text=True,
            errors="replace",
        )
    except OSError as e:  # missing, not executable, or `cwd` doesn't exist
        raise ToolError(f"{args[0]}: {e}") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{args[0]}: timed out after {timeout:.0f}s") from e
    return Completed(result.returncode, result.stdout, result.stderr or "")


def tail(text: str, lines: int) -> str:
    """The last `lines` lines of `text`."""
    return "\n".join(text.splitlines()[-lines:])


def log(message: str) -> None:
    """Print to stderr; results go to files."""
    print(message, file=sys.stderr, flush=True)
