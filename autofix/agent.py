"""The agent session: run `claude -p` in a service checkout and collect its usage.

The agent only edits files. It may read, search and edit, and run `./gradlew`;
it has no git, no network tools and no other shell commands. Whether its edit
counts is decided afterwards by verify.py, never here.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from string import Template

from autofix.proc import ToolError, log, run

DEFAULT_MODEL = "claude-opus-5-5"
MAX_TURNS = 40
SESSION_TIMEOUT = 15 * 60
PROMPTS = Path(__file__).parent / "prompts"

# Built-in tools the session has at all, and the ones it may use without a
# prompt. With --permission-mode dontAsk everything else is denied, so a
# shell command other than ./gradlew (git, curl, rm, a pipe) never runs.
TOOLS = "Read,Glob,Grep,Edit,Write,Bash"
ALLOWED_TOOLS = ["Read", "Glob", "Grep", "Edit", "Write", "Bash(./gradlew:*)"]

# The only variables the session inherits. Everything else, CI variables and
# other secrets included, is left out. ANTHROPIC_API_KEY is the one secret.
ENV_PASSTHROUGH = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "JAVA_HOME", "GRADLE_USER_HOME",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "JAVA_TOOL_OPTIONS",
    "ANTHROPIC_API_KEY",
)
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


def session_env(environ: dict[str, str] | None = None) -> dict[str, str]:
    source = os.environ if environ is None else environ
    env = {k: source[k] for k in ENV_PASSTHROUGH if k in source}
    env.update(ENV_FIXED)
    return env


def command(
    *, claude: str, model: str, max_turns: int, budget_usd: float | None, resume: str | None,
) -> list[str]:
    args = [
        claude, "-p",
        "--bare",  # no hooks, plugins, CLAUDE.md discovery or keychain; API key auth only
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
) -> AgentRun:
    """Run one session (or resume one) with the prompt on stdin."""
    args = command(claude=claude, model=model, max_turns=max_turns, budget_usd=budget_usd, resume=resume)
    started = time.monotonic()
    completed = run(args, cwd=repo, timeout=timeout, input=prompt, env=session_env(), merge_stderr=False)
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
