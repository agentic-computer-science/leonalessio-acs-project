"""The agent session: write the prompt and run the chosen agent program.

Two harnesses: Claude Code (Claude models, claude_code.py) and OpenCode
(Ollama models, opencode.py). Either way the agent only edits files. It may
read, search and edit, and run `./gradlew`; it has no git, no network tools
and no other shell commands. Whether its edit counts is decided afterwards by
verify.py, never here.
"""

from __future__ import annotations

from pathlib import Path
from string import Template

from autofix import claude_code, opencode as opencode_harness
from autofix.proc import ToolError, log
from autofix.session import AgentRun

HARNESSES = ("claude-code", "opencode")
DEFAULT_MODEL = "claude-opus-5-5"
MAX_TURNS = 40
SESSION_TIMEOUT = 15 * 60  # seconds
PROMPTS = Path(__file__).parent / "prompts"


def auth_mode(harness: str) -> str:
    """How the harness authenticates, for result.json; a missing Claude credential raises ToolError."""
    return opencode_harness.auth_mode() if harness == "opencode" else claude_code.auth_mode()


def run_session(
    prompt: str,
    *,
    harness: str,
    repo: str | Path,
    model: str,
    max_turns: int,
    timeout: float,
    budget_usd: float,
    resume: str | None,
    claude: str,
    opencode: str,
    ollama_url: str | None,
) -> AgentRun:
    """Run one session of the chosen harness, or continue the session `resume`."""
    if harness == "opencode":
        # No USD cap per session: Ollama reports no cost, so the turn cap bounds it.
        if not ollama_url:
            raise ToolError("the opencode harness needs an Ollama URL")
        return opencode_harness.run_session(
            prompt, repo=repo, opencode=opencode, model=model, ollama_url=ollama_url,
            max_turns=max_turns, timeout=timeout, resume=resume,
        )
    return claude_code.run_session(
        prompt, repo=repo, claude=claude, model=model,
        max_turns=max_turns, timeout=timeout, budget_usd=budget_usd, resume=resume,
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
