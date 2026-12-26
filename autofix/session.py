"""What every agent program shares: the environment it inherits, how it is run, its result."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path

from autofix.proc import Completed, run, tail

# The only variables a session inherits. Its agent program adds one credential
# and its own settings. Everything else, CI variables and other secrets
# included, is left out.
INHERITED_VARIABLES = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "JAVA_HOME", "GRADLE_USER_HOME",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "JAVA_TOOL_OPTIONS",
)


@dataclass
class AgentRun:
    """What one finished session did and cost."""

    session_id: str
    turns: int
    cost_usd: float
    seconds: float
    stop_reason: str  # as the agent program names it, see contracts.Session
    message: str  # the agent's last message, for the log


def inherited_env() -> dict[str, str]:
    """The allow-listed variables that are set."""
    return {name: os.environ[name] for name in INHERITED_VARIABLES if name in os.environ}


def run_timed(
    args: list[str], *, prompt: str, repo: str | Path, timeout: float, env: dict[str, str],
) -> tuple[Completed, float]:
    """Run an agent program in `repo` with the prompt on stdin; also return the seconds it took."""
    started = time.monotonic()
    completed = run(args, cwd=repo, timeout=timeout, input=prompt, env=env, merge_stderr=False)
    return completed, round(time.monotonic() - started, 1)


def last_line(completed: Completed) -> str:
    """The last line of the error output, or else of the output: usually says what went wrong."""
    return tail((completed.stderr or completed.output).strip(), 1) or "no output"
