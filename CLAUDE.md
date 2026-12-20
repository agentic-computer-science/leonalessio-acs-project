# cve-autofix

Pipeline that fixes known-vulnerable dependencies in Gradle / Spring Boot services.
Full plan: docs/PLAN.md. Work on one phase at a time.

## Rules
- Python 3.12, standard library only; pytest for tests.
- Scripts take every input as a CLI argument. Never read GITHUB_* or other CI
  variables inside autofix/.
- Code decides, the agent edits: only verify.py decides whether a fix counts.
- JSON files follow autofix/contracts.py. Change the contract there first,
  then update docs/PLAN.md.
- subprocess: argument lists, never shell=True; always a timeout; capture output.
- Exit codes: 0 passed, 1 check failed, 2 tool error.
- Logs go to stderr; results go to files.
- Never print secrets or the environment.
- No container images of our own: jobs run on ubuntu-latest and get their
  tools from .github/actions/setup.
- Pin versions: actions by commit SHA, Trivy (with checksum), Claude Code
  and OpenCode by exact version.

## Commands
- Tests: python -m pytest
- Verify on a service clone:
  python -m autofix.cli.verify --repo ../communication-service --base <sha> \
    --scan-dir ./scan --finding <id> --out ./verify

## Never
- Use aquasecurity/trivy-action.
- Give the fix job any secret other than the one credential of the chosen
  harness (ANTHROPIC_API_KEY or a subscription's CLAUDE_CODE_OAUTH_TOKEN for
  Claude Code, OLLAMA_API_KEY for OpenCode).
- Let actions/checkout persist credentials.
- Edit a service's tests, Gradle wrapper or workflows from the pipeline.
