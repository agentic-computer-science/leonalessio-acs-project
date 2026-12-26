"""The agent session: run the harness in a service checkout and collect its usage.

Two harnesses: Claude Code (`claude -p`, Claude models; here) and OpenCode
(`opencode run`, Ollama models; autofix/opencode.py). Either way the agent only
edits files. It may read, search and edit, and run `./gradlew`; it has no git,
no network tools and no other shell commands. Whether its edit counts is
decided afterwards by verify.py, never here.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from string import Template
from typing import Literal

from autofix import opencode as opencode_harness
from autofix.proc import ToolError, log, run, tail

Harness = Literal["claude-code", "opencode"]
HARNESSES: tuple[Harness, ...] = ("claude-code", "opencode")
DEFAULT_MODEL = "claude-opus-5-5"
MAX_TURNS = 40
SESSION_TIMEOUT = 15 * 60  # seconds
PROMPTS = Path(__file__).parent / "prompts"

# Built-in tools the session has at all, and the ones it may use without a
# prompt. With --permission-mode dontAsk everything else is denied
TOOLS = "Read,Glob,Grep,Edit,Write,Bash"
ALLOWED_TOOLS = ["Read", "Glob", "Grep", "Edit", "Write", "Bash(./gradlew:*)"]

# The only variables the session inherits, plus the one credential below.
# Everything else, CI variables and other secrets included, is left out.
ENV_PASSTHROUGH = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "JAVA_HOME", "GRADLE_USER_HOME",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "JAVA_TOOL_OPTIONS",
)
ENV_FIXED = {
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_TELEMETRY": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}

# How the session authenticates. An API key wins when both are set: its
# reported cost is what is billed. With a subscription token (from
# `claude setup-token`) the reported cost is only an estimate, and the
# subscription's usage limits apply.
Auth = Literal["api-key", "subscription"]
CREDENTIALS: dict[Auth, str] = {  # in order of preference
    "api-key": "ANTHROPIC_API_KEY",
    "subscription": "CLAUDE_CODE_OAUTH_TOKEN",
}

# claude's result subtypes that mean the session ran. Any other subtype, or an
# error before the first turn (bad key, no network), is a tool error.
RAN = {"success", "error_max_turns", "error_max_budget_usd", "error_during_execution"}


@dataclass
class AgentRun:
    """What one finished session did and cost."""

    session_id: str
    turns: int
    cost_usd: float
    seconds: float
    stop_reason: str  # claude's result subtype
    message: str  # the agent's last message, for the log


def auth_mode() -> Auth:
    """Which credential is set: ANTHROPIC_API_KEY first, then CLAUDE_CODE_OAUTH_TOKEN."""
    for auth, variable in CREDENTIALS.items():
        if os.environ.get(variable):
            return auth
    raise ToolError("set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`)")


def session_env(auth: Auth) -> dict[str, str]:
    """The session's whole environment: allow-listed variables, one credential, fixed settings."""
    names = (*ENV_PASSTHROUGH, CREDENTIALS[auth])
    return {name: os.environ[name] for name in names if name in os.environ} | ENV_FIXED


def command(
    *, claude: str, auth: Auth, model: str, max_turns: int, budget_usd: float, resume: str | None,
) -> list[str]:
    """The `claude -p` command line; `resume` is the session id to continue, if any."""
    # Both modes start without hooks, plugins, CLAUDE.md files or user settings.
    # --bare reads only ANTHROPIC_API_KEY, so a subscription token needs
    # --safe-mode, which turns off the same customizations but keeps normal auth.
    isolation = "--bare" if auth == "api-key" else "--safe-mode"
    args = [
        claude, "-p",
        isolation,
        "--strict-mcp-config",
        "--model", model,
        "--max-turns", str(max_turns),
        "--output-format", "json",
        "--permission-mode", "dontAsk",
        f"--tools={TOOLS}",
        "--allowedTools", *ALLOWED_TOOLS,
        "--max-budget-usd", f"{budget_usd:.2f}",
    ]
    if resume is not None:
        args += ["--resume", resume]
    return args


def run_session(
    prompt: str,
    *,
    repo: str | Path,
    harness: Harness,
    model: str,
    max_turns: int,
    timeout: float,
    budget_usd: float,
    resume: str | None,
    claude: str,
    auth: Auth,
    opencode: str,
    ollama_url: str | None,
) -> AgentRun:
    """Run one session (or resume one) with the prompt on stdin."""
    if harness == "opencode":
        # No USD cap per session: Ollama reports no cost, so the turn cap bounds it.
        if not ollama_url:
            raise ToolError("the opencode harness needs an Ollama URL")
        return opencode_harness.run_session(prompt, repo=repo, model=model, ollama_url=ollama_url,
                                            max_turns=max_turns, timeout=timeout, resume=resume,
                                            opencode=opencode)
    args = command(claude=claude, auth=auth, model=model, max_turns=max_turns, budget_usd=budget_usd,
                   resume=resume)
    started = time.monotonic()
    completed = run(args, cwd=repo, timeout=timeout, input=prompt, env=session_env(auth), merge_stderr=False)
    seconds = round(time.monotonic() - started, 1)
    try:
        result = parse_result(completed.output)
    except ToolError:
        last_line = tail((completed.stderr or completed.output).strip(), 1) or "no output"
        raise ToolError(f"claude exited with {completed.returncode}: {last_line[:300]}") from None
    return _to_agent_run(result, seconds)


def parse_result(stdout: str) -> dict:
    """The final JSON object `claude -p --output-format json` prints."""
    for line in reversed(stdout.splitlines()):
        if not line.strip().startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if data.get("type") == "result":
            return data
    raise ToolError("claude printed no JSON result")


def _to_agent_run(result: dict, seconds: float) -> AgentRun:
    """Read claude's result; a session that never really ran raises ToolError."""
    stop_reason = str(result.get("subtype", "unknown"))
    turns = int(result.get("num_turns") or 0)
    if stop_reason not in RAN or (result.get("is_error") and turns == 0):
        errors = "; ".join(str(e) for e in result.get("errors") or [])[:300]
        raise ToolError(f"claude session failed ({stop_reason}): {errors or result.get('result', '')}")
    if not result.get("session_id"):
        raise ToolError("claude result has no session_id")
    return AgentRun(
        session_id=str(result["session_id"]),
        turns=turns,
        cost_usd=float(result.get("total_cost_usd") or 0.0),
        seconds=seconds,
        stop_reason=stop_reason,
        message=str(result.get("result") or ""),
    )


def render(name: str, **values: str) -> str:
    """Fill prompts/<name>.md; every $placeholder must be given."""
    text = (PROMPTS / f"{name}.md").read_text(encoding="utf-8")
    try:
        return Template(text).substitute(values)
    except (KeyError, ValueError) as e:
        raise ToolError(f"prompts/{name}.md: bad or missing placeholder {e}") from e


def log_message(session: AgentRun) -> None:
    """Log what the session cost and the end of the agent's last message."""
    log(f"agent: {session.stop_reason}, {session.turns} turns, ${session.cost_usd:.2f}, {session.seconds:.0f}s")
    for line in session.message.strip().splitlines()[-5:]:
        log(f"agent> {line[:200]}")
