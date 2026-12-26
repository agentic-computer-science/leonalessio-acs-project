"""The OpenCode harness: `opencode run` with a model served by Ollama.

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
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from autofix.proc import ToolError, run

PROVIDER = "ollama"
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
ENV_FIXED = {
    "OPENCODE_DISABLE_AUTOUPDATE": "1",
    "OPENCODE_DISABLE_CLAUDE_CODE": "1",  # no ~/.claude/CLAUDE.md or skills
    "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
    "OPENCODE_DISABLE_MODELS_FETCH": "1",
    "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
}


def auth_mode(environ: dict[str, str] | None = None) -> Literal["api-key", "none"]:
    """api-key when OLLAMA_API_KEY is set (dingo), none for an Ollama without a token."""
    source = os.environ if environ is None else environ
    return "api-key" if source.get(TOKEN) else "none"


def config(*, model: str, ollama_url: str, max_turns: int, token: bool) -> dict:
    """The whole OpenCode config, passed in OPENCODE_CONFIG_CONTENT."""
    options: dict[str, object] = {"baseURL": ollama_url.rstrip("/") + "/v1"}
    if token:
        # Not apiKey: that would go out as `Authorization: Bearer`.
        options["headers"] = {"X-API-Key": "{env:" + TOKEN + "}"}
    return {
        "model": f"{PROVIDER}/{model}",
        "small_model": f"{PROVIDER}/{model}",
        "provider": {PROVIDER: {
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


def command(*, opencode: str, model: str, resume: str | None) -> list[str]:
    # A fixed --title, so no model call goes into naming the session.
    args = [opencode, "run", "--format", "json", "--model", f"{PROVIDER}/{model}", "--title", "cve-autofix"]
    if resume is not None:
        args += ["--session", resume]
    return args


def session_env(cfg: dict, environ: dict[str, str] | None = None) -> dict[str, str]:
    """The allow-listed variables, OLLAMA_API_KEY if set, and the config."""
    from autofix.agent import ENV_PASSTHROUGH

    source = os.environ if environ is None else environ
    env = {k: source[k] for k in ENV_PASSTHROUGH if k in source}
    if source.get(TOKEN):
        env[TOKEN] = source[TOKEN]
    env.update(ENV_FIXED)
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps(cfg)
    return env


@dataclass
class Events:
    session_id: str | None = None
    steps: int = 0
    cost_usd: float = 0.0
    text: str = ""
    errors: list[str] = field(default_factory=list)


def parse_events(stdout: str) -> Events:
    """What `opencode run --format json` printed: one JSON event per line."""
    events = Events()
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        events.session_id = event.get("sessionID") or events.session_id
        part = event.get("part") if isinstance(event.get("part"), dict) else {}
        kind = event.get("type")
        if kind == "step_finish":
            events.steps += 1
            events.cost_usd += float(part.get("cost") or 0.0)
        elif kind == "text" and part.get("text"):
            events.text = str(part["text"])
        elif kind == "error":
            events.errors.append(_error_text(event.get("error")))
    return events


def _error_text(error: object) -> str:
    if isinstance(error, dict):
        data = error.get("data")
        if isinstance(data, dict) and data.get("message"):
            return str(data["message"])
        return str(error.get("name") or error)
    return str(error)


def run_session(
    prompt: str, *, repo: str | Path, model: str, ollama_url: str, max_turns: int, timeout: float,
    resume: str | None = None, opencode: str = "opencode",
):
    """Run one session (or continue one) with the prompt on stdin."""
    from autofix.agent import AgentRun

    cfg = config(model=model, ollama_url=ollama_url, max_turns=max_turns, token=auth_mode() == "api-key")
    env = session_env(cfg)
    started = time.monotonic()
    completed = run(command(opencode=opencode, model=model, resume=resume), cwd=repo, timeout=timeout,
                    input=prompt, env=env, merge_stderr=False)
    seconds = round(time.monotonic() - started, 1)
    events = parse_events(completed.output)
    if events.steps == 0 or not events.session_id:
        # Never got to the model: Ollama unreachable, a bad token, an unknown model.
        detail = events.errors[-1:] or (completed.stderr or completed.output).strip().splitlines()[-1:] or ["no output"]
        raise ToolError(f"opencode exited with {completed.returncode}: {detail[0][:300]}")
    if events.errors or completed.returncode != 0:
        stop_reason = "error"
    elif events.steps >= max_turns:
        stop_reason = "max_steps"
    else:
        stop_reason = "success"
    return AgentRun(session_id=events.session_id, turns=events.steps, cost_usd=round(events.cost_usd, 4),
                    seconds=seconds, stop_reason=stop_reason, message=events.text)
