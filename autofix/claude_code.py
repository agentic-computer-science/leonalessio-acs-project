"""Claude Code: `claude -p` with a Claude model."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from autofix.proc import ToolError
from autofix.session import AgentRun, inherited_env, last_line, run_timed

# Built-in tools the session has at all, and the ones it may use without a
# prompt. With --permission-mode dontAsk everything else is denied
TOOLS = "Read,Glob,Grep,Edit,Write,Bash"
ALLOWED_TOOLS = ["Read", "Glob", "Grep", "Edit", "Write", "Bash(./gradlew:*)"]

# Always set: no self-updates, no usage data.
SETTINGS = {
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


def auth_mode() -> Auth:
    """Which credential is set: ANTHROPIC_API_KEY first, then CLAUDE_CODE_OAUTH_TOKEN."""
    for auth, variable in CREDENTIALS.items():
        if os.environ.get(variable):
            return auth
    raise ToolError("set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`)")


def session_env(auth: Auth) -> dict[str, str]:
    """The session's whole environment: inherited variables, one credential, fixed settings."""
    variable = CREDENTIALS[auth]
    return inherited_env() | {variable: os.environ[variable]} | SETTINGS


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
    claude: str,
    model: str,
    max_turns: int,
    timeout: float,
    budget_usd: float,
    resume: str | None,
) -> AgentRun:
    """Run one session (or resume one)."""
    auth = auth_mode()
    args = command(claude=claude, auth=auth, model=model, max_turns=max_turns, budget_usd=budget_usd,
                   resume=resume)
    completed, seconds = run_timed(args, prompt=prompt, repo=repo, timeout=timeout, env=session_env(auth))
    try:
        result = parse_result(completed.output)
    except ToolError:
        raise ToolError(f"claude exited with {completed.returncode}: {last_line(completed)[:300]}") from None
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
