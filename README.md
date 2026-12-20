# cve-autofix

Fixes known-vulnerable dependencies in Gradle / Spring Boot services: Trivy
finds them, an agent bumps the versions, and `verify.py` decides whether the
fix counts. The plan is in [docs/PLAN.md](docs/PLAN.md).

## Run it on GitHub

Actions → **autofix** → Run workflow. Pick the services, the **harness** and
the **model**:

- `claude-code` with a Claude model. Needs the secret `ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN`.
- `opencode` with an Ollama model. Needs the variable `OLLAMA_URL` (the
  Ollama server, e.g. `https://dingo.fri.uni-lj.si`) and, if it wants a key,
  the secret `OLLAMA_API_KEY`, sent as the `X-API-Key` header.

## Run it locally with Ollama

Needs Python 3.12, Java 21, Trivy, `opencode-ai@1.19.6` and a running Ollama
with the model pulled (Linux or macOS; on Windows use WSL). Ollama's default
context is short for tool use, so start it with `OLLAMA_CONTEXT_LENGTH=32768`.

```bash
python -m autofix.cli.scan --repo ../communication-service --out ./scan
python -m autofix.cli.orchestrator --harness opencode --model qwen3.5:4b \
  --ollama-url http://localhost:11434 \
  --repo ../communication-service --scan-dir ./scan --out ./fix
```

The fixes land as commits in the service clone and as patches in `./fix/patches`;
`./fix/result.json` has each finding's outcome.
