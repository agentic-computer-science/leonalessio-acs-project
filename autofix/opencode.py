"""OpenCode: `opencode run` with a model served by Ollama.

The same rules as Claude Code: the agent may read, search and edit files, and
run `./gradlew`; every other tool, shell command and path outside the
checkout is denied. `opencode run` never asks: what a rule doesn't allow is
rejected. The model comes from Ollama's OpenAI-compatible API at
<ollama-url>/v1; OLLAMA_API_KEY, if set, is sent in the X-API-Key header
(what dingo expects), and no Authorization header is sent.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from autofix.proc import ToolError
from autofix.session import AgentRun, inherited_env, last_line, run_timed

TOKEN = "OLLAMA_API_KEY"

# Last matching rule wins, so the catch-all deny comes first.
PERMISSION = {
    "*": "deny",
    "read": "allow",
    "glob": "allow",
    "grep": "allow",
    "edit": "allow",
    "bash": {"*": "deny", "./gradlew": "allow", "./gradlew *": "allow"},
}

# Always set: no self-updates, no downloads, no user settings.
SETTINGS = {
    "OPENCODE_DISABLE_AUTOUPDATE": "1",
    "OPENCODE_DISABLE_CLAUDE_CODE": "1",  # no ~/.claude/CLAUDE.md or skills
    "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
    "OPENCODE_DISABLE_MODELS_FETCH": "1",
    "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
}


def auth_mode() -> Literal["api-key", "none"]:
    """api-key when OLLAMA_API_KEY is set (dingo), none for an Ollama without a token."""
    return "api-key" if os.environ.get(TOKEN) else "none"


def config(*, model: str, ollama_url: str, max_turns: int) -> dict:
    """The whole OpenCode config, passed in OPENCODE_CONFIG_CONTENT."""
    options: dict[str, object] = {"baseURL": ollama_url.rstrip("/") + "/v1"}
    if auth_mode() == "api-key":
        # Not apiKey: that would go out as `Authorization: Bearer`.
        # OpenCode fills in {env:...} itself, so the token isn't in the config.
        options["headers"] = {"X-API-Key": "{env:" + TOKEN + "}"}
    return {
        "model": f"ollama/{model}",
        "small_model": f"ollama/{model}",
        "provider": {"ollama": {
            "npm": "@ai-sdk/openai-compatible",
            "name": "Ollama",
            "options": options,
            "models": {model: {"name": model}},
        }},
        "permission": PERMISSION,
        "agent": {"build": {"steps": max_turns}},
        "share": "disabled",
        "autoupdate": False,
        "snapshot": False,
    }


def session_env(config: dict) -> dict[str, str]:
    """The session's whole environment: inherited variables, the token if set, settings, config."""
    env = inherited_env() | SETTINGS | {"OPENCODE_CONFIG_CONTENT": json.dumps(config)}
    if auth_mode() == "api-key":
        env[TOKEN] = os.environ[TOKEN]
    return env


def command(*, opencode: str, model: str, resume: str | None) -> list[str]:
    """The `opencode run` command line; `resume` is the session id to continue, if any."""
    # A fixed --title, so no model call goes into naming the session.
    args = [opencode, "run", "--format", "json", "--model", f"ollama/{model}", "--title", "cve-autofix"]
    if resume is not None:
        args += ["--session", resume]
    return args


def run_session(
    prompt: str,
    *,
    repo: str | Path,
    opencode: str,
    model: str,
    ollama_url: str,
    max_turns: int,
    timeout: float,
    resume: str | None,
) -> AgentRun:
    """Run one session (or continue one)."""
    args = command(opencode=opencode, model=model, resume=resume)
    env = session_env(config(model=model, ollama_url=ollama_url, max_turns=max_turns))
    completed, seconds = run_timed(args, prompt=prompt, repo=repo, timeout=timeout, env=env)

    events = parse_events(completed.output)
    if events.steps == 0 or not events.session_id:
        # Never got to the model: Ollama unreachable, a bad token, an unknown model.
        detail = events.errors[-1] if events.errors else last_line(completed)
        raise ToolError(f"opencode exited with {completed.returncode}: {detail[:300]}")

    if events.errors or completed.returncode != 0:
        stop_reason = "error"
    elif events.steps >= max_turns:
        stop_reason = "max_steps"
    else:
        stop_reason = "success"
    return AgentRun(
        session_id=events.session_id,
        turns=events.steps,
        cost_usd=round(events.cost_usd, 4),
        seconds=seconds,
        stop_reason=stop_reason,
        message=events.text,
    )


@dataclass
class Events:
    """Everything we need from the events of one session."""

    session_id: str | None = None
    steps: int = 0
    cost_usd: float = 0.0
    text: str = ""  # the last message
    errors: list[str] = field(default_factory=list)


def parse_events(stdout: str) -> Events:
    """What `opencode run --format json` printed: one JSON event per line."""
    events = Events()
    for line in stdout.splitlines():
        if not line.strip().startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        events.session_id = event.get("sessionID") or events.session_id
        part = event.get("part") or {}
        match event.get("type"):
            case "step_finish":
                events.steps += 1
                events.cost_usd += float(part.get("cost") or 0.0)
            case "text":
                events.text = str(part.get("text") or events.text)
            case "error":
                events.errors.append(_error_text(event.get("error")))
    return events


def _error_text(error: object) -> str:
    """The error's message, or else its name."""
    if not isinstance(error, dict):
        return str(error)
    data = error.get("data")
    if isinstance(data, dict) and data.get("message"):
        return str(data["message"])
    return str(error.get("name") or error)
