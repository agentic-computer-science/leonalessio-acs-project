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
    returncode: int
    output: str  # stdout, with stderr interleaved unless merge_stderr=False
    stderr: str = ""


def run(args: list[str], *, cwd: str | Path, timeout: float, merge_stderr: bool = True) -> Completed:
    """Run a command; a missing tool or a timeout raises ToolError."""
    log(f"$ {' '.join(args)}  (in {cwd})")
    try:
        p = subprocess.run(
            args,
            cwd=cwd,
            timeout=timeout,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            text=True,
            errors="replace",
        )
    except FileNotFoundError as e:
        raise ToolError(f"{args[0]}: not found") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{args[0]}: timed out after {timeout:.0f}s") from e
    return Completed(p.returncode, p.stdout or "", p.stderr or "")


def tail(text: str, lines: int) -> str:
    return "\n".join(text.splitlines()[-lines:])


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)
