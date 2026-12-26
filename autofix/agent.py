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
from autofix.proc import ToolError, log, run

Harness = Literal["claude-code", "opencode"]
HARNESSES: tuple[Harness, ...] = ("claude-code", "opencode")
DEFAULT_MODEL = "claude-opus-5-5"
MAX_TURNS = 40
SESSION_TIMEOUT = 15 * 60
PROMPTS = Path(__file__).parent / "prompts"

# Built-in tools the session has at all, and the ones it may use without a
# prompt. With --permission-mode dontAsk everything else is denied, so a
# shell command other than ./gradlew (git, curl, rm, a pipe) never runs.
TOOLS = "Read,Glob,Grep,Edit,Write,Bash"
ALLOWED_TOOLS = ["Read", "Glob", "Grep", "Edit", "Write", "Bash(./gradlew:*)"]

# The only variables the session inherits, plus the one credential below.
# Everything else, CI variables and other secrets included, is left out.
ENV_PASSTHROUGH = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "JAVA_HOME", "GRADLE_USER_HOME",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "JAVA_TOOL_OPTIONS",
)

# How the session authenticates. An API key wins when both are set: its
# reported cost is what is billed. With a subscription token (from
# `claude setup-token`) the reported cost is only an estimate, and the
# subscription's usage limits apply.
Auth = Literal["api-key", "subscription"]
CREDENTIALS: dict[str, str] = {
    "api-key": "ANTHROPIC_API_KEY",
    "subscription": "CLAUDE_CODE_OAUTH_TOKEN",
}
ENV_FIXED = {
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_TELEMETRY": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}

# claude's result subtypes that mean the session ran; anything else with no
# turns is a tool error (bad key, no network, bad flags).
RAN = {"success", "error_max_turns", "error_max_budget_usd", "error_during_execution"}


@dataclass
class AgentRun:
    session_id: str
    turns: int
    cost_usd: float
    seconds: float
    stop_reason: str  # claude's result subtype
    message: str  # the agent's last message, for the log


def auth_mode(environ: dict[str, str] | None = None) -> Auth:
    """Which credential is set: ANTHROPIC_API_KEY first, then CLAUDE_CODE_OAUTH_TOKEN."""
    source = os.environ if environ is None else environ
    for mode, variable in CREDENTIALS.items():
        if source.get(variable):
            return mode  # type: ignore[return-value]
    raise ToolError("set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`)")


def session_env(auth: Auth, environ: dict[str, str] | None = None) -> dict[str, str]:
    """The allow-listed variables plus the one credential `auth` names."""
    source = os.environ if environ is None else environ
    env = {k: source[k] for k in ENV_PASSTHROUGH if k in source}
    variable = CREDENTIALS[auth]
    if not source.get(variable):
        raise ToolError(f"{variable} is not set")
    env[variable] = source[variable]
    env.update(ENV_FIXED)
    return env


def command(
    *, claude: str, model: str, max_turns: int, budget_usd: float | None, resume: str | None,
    auth: Auth = "api-key",
) -> list[str]:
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
    ]
    if budget_usd is not None:
        args += ["--max-budget-usd", f"{budget_usd:.2f}"]
    if resume is not None:
        args += ["--resume", resume]
    return args


def parse_result(stdout: str) -> dict:
    """The final JSON object `claude -p --output-format json` prints."""
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict) and data.get("type") == "result":
                return data
    raise ToolError("claude printed no JSON result")


def run_session(
    prompt: str,
    *,
    repo: str | Path,
    model: str = DEFAULT_MODEL,
    max_turns: int = MAX_TURNS,
    timeout: float = SESSION_TIMEOUT,
    budget_usd: float | None = None,
    resume: str | None = None,
    claude: str = "claude",
    auth: Auth = "api-key",
    harness: Harness = "claude-code",
    opencode: str = "opencode",
    ollama_url: str | None = None,
) -> AgentRun:
    """Run one session (or resume one) with the prompt on stdin."""
    if harness == "opencode":
        # No USD cap per session: Ollama reports no cost, so the turn cap bounds it.
        if not ollama_url:
            raise ToolError("the opencode harness needs an Ollama URL")
        return opencode_harness.run_session(prompt, repo=repo, model=model, ollama_url=ollama_url,
                                            max_turns=max_turns, timeout=timeout, resume=resume,
                                            opencode=opencode)
    args = command(claude=claude, model=model, max_turns=max_turns, budget_usd=budget_usd, resume=resume,
                   auth=auth)
    env = session_env(auth)
    started = time.monotonic()
    completed = run(args, cwd=repo, timeout=timeout, input=prompt, env=env, merge_stderr=False)
    seconds = round(time.monotonic() - started, 1)
    try:
        data = parse_result(completed.output)
    except ToolError:
        detail = (completed.stderr or completed.output).strip().splitlines()[-1:] or ["no output"]
        raise ToolError(f"claude exited with {completed.returncode}: {detail[0][:300]}") from None

    stop_reason = str(data.get("subtype", "unknown"))
    turns = int(data.get("num_turns") or 0)
    if stop_reason not in RAN or (data.get("is_error") and turns == 0):
        errors = "; ".join(str(e) for e in data.get("errors") or [])[:300]
        raise ToolError(f"claude session failed ({stop_reason}): {errors or data.get('result', '')}")
    session_id = data.get("session_id")
    if not session_id:
        raise ToolError("claude result has no session_id")
    return AgentRun(
        session_id=str(session_id),
        turns=turns,
        cost_usd=float(data.get("total_cost_usd") or 0.0),
        seconds=seconds,
        stop_reason=stop_reason,
        message=str(data.get("result") or ""),
    )


def render(name: str, **values: str) -> str:
    """Fill prompts/<name>.md; every $placeholder must be given."""
    text = (PROMPTS / f"{name}.md").read_text(encoding="utf-8")
    try:
        return Template(text).substitute(values)
    except (KeyError, ValueError) as e:
        raise ToolError(f"prompts/{name}.md: bad or missing placeholder {e}") from e


def log_message(run_: AgentRun) -> None:
    last = run_.message.strip().splitlines()[-5:]
    log(f"agent: {run_.stop_reason}, {run_.turns} turns, ${run_.cost_usd:.2f}, {run_.seconds:.0f}s")
    for line in last:
        log(f"agent> {line[:200]}")
