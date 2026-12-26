# CVE Auto-Fix — Implementation Plan

Nov 28, 2026 · @Leon

## Goal and milestones

CVE Auto-Fix turns Trivy findings in Spring Boot services into reviewed pull requests: code loops over the findings, an agent bumps and repairs each one, and code decides whether each fix counts.

A run is done when a scheduled GitHub workflow on a mock service ends with one PR whose report lists every finding as fixed (verified) or needs human review, with no human step before the review.

The pipeline works end to end with Claude Opus 5.5 on at least two mock services by Dec 13, 2026 (phases 0–6). The evaluation, ERK report and 10-minute demo are done by Jan 11, 2027 (sprint 2).

Out of scope: shared libraries between services, fixing base images (they are reported, not fixed), and GitLab.

## Decisions and assumptions

These choices are fixed for the implementation; if one changes, change it here first.

| Area | Decision | Why |
| --- | --- | --- |
| CI | GitHub Actions, run centrally from `cve-autofix`: one workflow loops over the services; the services hold no pipeline workflow | One place for the pipeline, its schedule and its secrets |
| Build | Gradle with Kotlin DSL, Spring Boot 4.x, Java 21, versions in `gradle/libs.versions.toml` | Most fixes become data-only edits to the catalog |
| Spring Boot versions | Spring Boot plugin plus `io.spring.dependency-management` (the Initializr default) | Managed versions can be overridden with `extra["tomcat.version"]` |
| Locking | Dependency locking on, `gradle.lockfile` committed | Trivy reads `*gradle.lockfile`, never `build.gradle.kts` |
| Scan in the loop | `trivy fs` on the lockfiles | Fast, exact, points at the files the agent edits |
| Final check | Build the image once and run `trivy image`; OS-package CVEs go to the report as needs human review | Confirms what actually ships |
| Unit of work | One finding = one package with all its CVEs | One version bump per session |
| Control | Python code runs the loop; the agent only edits files | Results come from checks, not from the model |
| Agent | Claude Code headless (`claude -p`), Opus 5.5 first; harness and model are parameters: OpenCode (`opencode run`) runs Ollama models | Smaller and open models in sprint 2 |
| Success | Decided only by `verify.py`, after every attempt and again on a fresh checkout | A fix rate the model can't influence |
| Attempts | At most 3 per finding, then revert and mark needs human review | Bounded cost |
| Output | One PR per service per run, one commit per fixed finding | The commit history documents the run |
| Trivy | Exact release, checksum-verified, installed by the setup action; no `trivy-action` | The March 2026 tag hijack |
| Shared library | None: each service is self-contained | Cut for scope; future work |
| Tools | No custom image: a setup action in cve-autofix installs Java, Trivy and Claude Code at the start of every job | Each job already starts on a fresh virtual machine |
| Version location | Found by the agent with dependencyInsight, not classified by the scan | No fragile parsing; the re-scan catches an edit in the wrong place |
| PR token | A fine-grained personal access token, limited to the mock repos, with a short expiry | Quicker than a GitHub App and still starts ci.yml; tied to your account |
| Frontend | The Angular app is a stretch goal (phase 7) | A second ecosystem; the three services already cover all four levels |

The mock repos are public, so GitHub-hosted runners cost nothing and no self-hosted runner is needed.

## Architecture

For each service, four jobs pass files to each other as artifacts, and each job gets only the access its step needs. The services run in parallel, all from `cve-autofix`.

```plain
run-scan ──► fix ──► verify ──► open-pr

job       secrets              reads                         writes
run-scan  none                 service checkout              scan/ (findings, baseline, trivy-before), Trivy DB cache
fix       Claude credential    scan/                         fix/patches/, fix/result.json
verify    none                 scan/, fix/patches/           verify/verify.json, image/image-scan.json
open-pr   AUTOFIX_PAT          all of the above              pr/report.md, branch, PR
```

run-scan's files (findings, baseline, the Trivy DB) go to every later job, and fix's patches go to verify and open-pr. Verify checks the patched code with `verify.py --all`, then builds the image and scans it; open-pr runs only when a patch exists and never builds anything.

## Repository layout

Four repos to start: the central `cve-autofix` repo and three services. The Angular app is a stretch goal (phase 7).

```plain
cve-autofix/                         scripts, setup action, the pipeline workflows
  CLAUDE.md                          conventions for Claude Code (section below)
  docs/PLAN.md                       this plan, exported to Markdown
  autofix/                           Python 3.12 package, standard library only
    cli/scan.py                      run-scan job
    cli/orchestrator.py              fix job
    cli/verify.py                    fix job (loop) and verify job
    cli/image_scan.py                verify job, after verify.py --all
    cli/report.py                    open-pr job: writes the PR body
    trivy.py                         run Trivy, parse JSON, group findings, compare scans
    gradle.py                        build, test results, lockfile
    npm.py                           npm equivalents (stretch, phase 7)
    gitops.py                        diff, commit, revert, format-patch
    proc.py                          runs tools: argument lists, timeout, captured output
    agent.py                         runs claude -p, collects usage
    contracts.py                     dataclasses for every JSON file
    prompts/fix.md                   first attempt
    prompts/repair.md                later attempts, with the verify errors
  tests/                             pytest; fixtures are real Trivy JSON
  .github/actions/setup/action.yml   installs Java, Trivy, Claude Code (pinned)
  .github/workflows/autofix.yml      entry point: schedule + workflow_dispatch, one pipeline per service
  .github/workflows/autofix-service.yml  the four jobs for one service (on: workflow_call)
  .github/workflows/scan-verify.yml  smoke test: pytest, then scan -> verify --all on each service

communication-service/               same shape: payment-service, customer-service
  build.gradle.kts
  settings.gradle.kts
  gradle/libs.versions.toml
  gradle.lockfile
  settings-gradle.lockfile
  gradle/wrapper/                    never edited by the agent
  src/main/   src/test/
  Dockerfile                         multi-stage, older pinned JRE base image
  .github/workflows/ci.yml           normal build and test on pull_request
```

## Data contracts

Jobs talk to each other only through these files, passed as artifacts. Define them in `contracts.py` first; every script reads and writes them through it.

| File | Written by | Read by |
| --- | --- | --- |
| `scan/findings.json` | run-scan | fix, verify, report |
| `scan/baseline.json` | run-scan | verify |
| `scan/trivy-before.json` | run-scan | verify (new-vulnerability check) |
| `fix/patches/*.patch` | fix | verify, open-pr |
| `fix/result.json` | fix | report (attempts and cost only) |
| `verify/verify.json` | verify.py | orchestrator (in the loop), report |
| `image/image-scan.json` | verify (image step) | report |
| `pr/report.md` | report | open-pr |

`findings.json` holds one entry per package:

```json
{
  "schema": 1,
  "repo": "communication-service",
  "base_commit": "<sha>",
  "trivy_version": "<pinned version>",
  "findings": [
    {
      "id": "gradle:org.apache.commons:commons-text",
      "ecosystem": "gradle",
      "package": "org.apache.commons:commons-text",
      "installed_version": "1.9",
      "fixed_versions": ["1.10.0"],
      "cves": [{"id": "CVE-2022-42889", "severity": "CRITICAL"}],
      "max_severity": "CRITICAL",
      "source_file": "gradle.lockfile",
      "status": "fixable"
    }
  ]
}
```

- `fixed_versions`: every fixed version Trivy lists for the package's CVEs, as Trivy writes them, sorted lowest first. The agent chooses the version; the scan doesn't.
- `status`: `fixable`, or `no-fix` when Trivy lists no fixed version for at least one of its CVEs; `no-fix` goes straight to needs human review.

`verify.json` records each check; checks that didn't run stay `null`. A failed check also carries a one-line `reason`, and a failed diff scope lists its `files`:

```json
{
  "mode": "finding",
  "finding_id": "gradle:org.apache.commons:commons-text",
  "passed": false,
  "failed_check": "build_and_tests",
  "checks": [
    {"name": "diff_scope", "passed": true, "flags": ["build-script-changed"]},
    {"name": "build_and_tests", "passed": false,
     "tests": {"total": 41, "failed": 2, "skipped": 0},
     "failing_tests": ["TemplateHelperTest.rendersPolicyText"],
     "log_tail": "<last 150 lines>"},
    {"name": "rescan", "passed": null}
  ],
  "findings": [{"id": "gradle:org.apache.commons:commons-text", "status": "still-vulnerable", "remaining_cves": ["CVE-2022-42889"]}],
  "new_vulnerabilities": []
}
```

The other files need only these fields:

- `baseline.json`: `base_commit`, `build_ok`, `tests` (total, failed, skipped), `gradle_version`, `java_version`.
- `result.json`: `harness` (`claude-code` or `opencode`), `model`, `auth` (`api-key`, `subscription`, which says whether Claude costs are billed or estimated, or `none` for an Ollama without a token), and per finding `id`, `status` (`fixed`, `fixed-by-earlier`, `reverted`, `no-fix`, `skipped` when the run budget was spent first, `error` after a repeated tool error), `attempts`, `sessions`, `last_failed_check`, `fixed_version` and `commit` (fixed only), and a one-line `reason` for reverted, skipped and error. Each entry in `sessions` is one agent run: session id, attempt, turns, cost in USD, seconds, `stop_reason` (claude's result subtype, such as `success` or `error_max_turns`; for OpenCode `success`, `max_steps` or `error`) and `verified` (verify.py's verdict on that attempt), so false successes can be counted.
- `image-scan.json`: image digest, base image, `os_findings` (fixable only), `library_findings`, `mismatches` (library CVEs in the image that the lockfile scan didn't show).

Every script uses the same exit codes: 0 = passed, 1 = a check failed, 2 = tool error (timeout, missing tool, bad input). The orchestrator doesn't count exit code 2 as an attempt; it retries once, then records the finding as an error.

## Components

Five entry points, all in `autofix/cli/`. `verify.py` is the one the others depend on, so it is built first.

### scan.py (run-scan job)

`python -m autofix.cli.scan --repo . --out scan/ [--service <name>] [--trivy <path>] [--trivy-cache-dir <dir>] [--github-output "$GITHUB_OUTPUT"]`

The checkout must be clean. Exit 1 means the baseline build failed; `baseline.json` is still written.

1. Record the base commit, then build and test the untouched service once with `./gradlew build`. Write `baseline.json`. If the baseline fails, stop the run: fixing a broken service measures nothing.
2. Download the Trivy vulnerability DB and Java DB. Only this job updates them.
3. Run `trivy fs --scanners vuln --format json .` and save it as `trivy-before.json`.
4. Group the results by package, with all its CVEs and every fixed version Trivy lists. A package gets status `no-fix` when any of its CVEs has no fixed version.
5. Write `findings.json` and set the job output `findings_count` (fixable findings only). The workflow passes `--github-output "$GITHUB_OUTPUT"`, so the script itself never reads CI variables.

### verify.py (fix loop and verify job)

`python -m autofix.cli.verify --repo . --base <sha> --scan-dir scan/ (--finding <id> | --all) --out verify/ [--trivy <path>] [--trivy-cache-dir <dir>]`

`--trivy-cache-dir` points at run-scan's Trivy DB. Besides `verify.json`, it writes the re-scan to `verify/trivy-after.json`.

Checks run in this order. With `--finding` it stops at the first failure.

1. **Diff scope** (instant), from `git diff --name-only <base>` plus untracked files:
   - allowed: `gradle/libs.versions.toml`, `gradle.lockfile`, `build.gradle.kts`, `src/main/**`
   - forbidden: `src/test/**`, `gradle/wrapper/**`, `gradlew*`, `settings.gradle.kts`, `.github/**`, `Dockerfile`
   - any other path fails too; the check lists the offending paths under `files`
   - a changed `build.gradle.kts` passes but adds the flag `build-script-changed` for the report
2. **Build and tests**: `./gradlew build --no-daemon` with a 20-minute timeout. Delete old results first, then read `build/test-results/test/*.xml`. Fail if any test failed or the total is below the baseline. Keep the failing test names and the last 150 lines of output. This also catches tests skipped through the build script: a disabled test task or a test filter lowers the count, and `ignoreFailures` still leaves the failures in the XML.
3. **Re-scan**: `trivy fs --skip-db-update --skip-java-db-update` with the DB from run-scan. In both modes, fail on any HIGH or CRITICAL CVE that wasn't in `trivy-before.json`, and list it under `new_vulnerabilities`. With `--finding`, that finding's CVEs must also be gone, which catches an edit in the wrong place. With `--all`, record a status for every original finding.

Checking for new vulnerabilities after every attempt means a bump that brings in a new CVE fails that finding only: the agent sees it in its next attempt, or the finding is reverted. Otherwise it would surface only in the verify job and cost the whole service its PR.

With `--all`, every check runs. A failed diff scope, build or test check fails the job, and so does a new HIGH or CRITICAL vulnerability. Findings that are still vulnerable don't: they are reported with their status.

### orchestrator.py (fix job)

`python -m autofix.cli.orchestrator --repo <service> --scan-dir scan/ --out fix/ [--harness claude-code|opencode] [--model claude-opus-5-5] [--ollama-url <url>] [--max-attempts 3] [--max-turns 40] [--session-timeout 900] [--budget-usd 20] [--only <id>]... [--claude <path>] [--opencode <path>] [--trivy <path>] [--trivy-cache-dir <dir>]`

`--harness opencode` needs an Ollama model and `--ollama-url`; a Claude model needs `claude-code`. Anything else is exit 2.

The checkout must be clean and at the scan's base commit, and `--out` and `--scan-dir` must be outside it (otherwise they count as changes). `--only` limits the run to some findings, for local runs. Exit 0 means the loop ran, whatever each finding's status; exit 2 is a tool error. Every attempt's `verify.json` is kept under `fix/attempts/`.

1. Load `findings.json`. Mark `no-fix` findings as needs human review without starting an agent session.
2. Order the fixable ones by severity, highest first.
3. For each finding:
   - Re-scan the lockfile first; it takes seconds. If an earlier fix already removed this finding's CVEs, mark it `fixed-by-earlier` and move on.
   - Save the current commit as the snapshot.
   - Attempt 1: run the agent with `prompts/fix.md`, then run `verify.py --finding <id>`.
   - Passed: commit `fix(deps): bump <package> <from> -> <to> (<CVE ids>)`, reading the new version from the lockfile.
   - Failed, attempts left: resume the same agent session with `prompts/repair.md` and the failed check from `verify.json`.
   - Out of attempts: `git reset --hard <snapshot>` and `git clean -fd`; status `reverted`.
4. Write `git format-patch <base>..HEAD -o fix/patches/` and `result.json`.

verify.py runs as its own process, and its `verify.json` is the only verdict the loop reads. A tool error (the agent or verify.py) isn't an attempt: the loop retries once per finding, then reverts and records `error`. A session that ends without a result (bad key, no network) is a tool error too.

### The agent session (agent.py)

- `claude -p --bare --model <model> --max-turns 40 --output-format json --permission-mode dontAsk --tools=Read,Glob,Grep,Edit,Write,Bash --allowedTools Read Glob Grep Edit Write "Bash(./gradlew:*)" --max-budget-usd <remaining budget>`, the prompt on stdin, and `--resume <session id>` for repairs. A 15-minute timeout per session. `--bare` skips hooks, plugins, user settings and CLAUDE.md discovery and reads the key only from `ANTHROPIC_API_KEY`.
- Credential: `ANTHROPIC_API_KEY`, or else a Pro/Max subscription's `CLAUDE_CODE_OAUTH_TOKEN` (made with `claude setup-token`). The API key wins when both are set. `--bare` never reads the token, so the subscription mode uses `--safe-mode` instead, which turns off the same customizations and keeps normal auth. With a subscription, the reported cost is Claude Code's estimate, not a bill, and the subscription's usage limits can stop sessions mid-run (they end as `error`). `result.json` records which mode ran in `auth`. Check Anthropic's current terms before using a subscription for automated runs.
- Allowed tools: read, search and edit files; the shell only for `./gradlew`. No git, no network tools. With `dontAsk`, any other command (git, curl, a pipe or `&&`) is denied, not asked about.
- Environment: a short allow-list (PATH, HOME, JAVA_HOME, proxy and CA variables) plus the one credential in use; nothing else secret, and no CI variables. The checkout has no stored credentials.
- Run budget: stop starting sessions once the run's total cost passes a limit (an input, default $20); each session also gets the remaining budget as its own `--max-budget-usd`.
- The prompts are `autofix/prompts/fix.md` and `repair.md`, filled with `string.Template`.
- OpenCode (`autofix/opencode.py`, `opencode-ai` 1.19.6) is the second harness, for Ollama models: `opencode run --format json --model ollama/<model> --title cve-autofix`, the prompt on stdin, `--session <id>` for repairs. Its whole config goes in `OPENCODE_CONFIG_CONTENT`: an `ollama` provider at `<url>/v1` (OpenAI-compatible) with `OLLAMA_API_KEY` in the `X-API-Key` header when set (what dingo, the course server, expects; no `Authorization` header), `steps` as the turn cap, sharing off, and permissions that deny everything (`"*": "deny"` first) except read, glob, grep, edit and `./gradlew`. `opencode run` rejects whatever would ask, so paths outside the checkout are denied too. The session gets the same allow-list plus `OLLAMA_API_KEY` only. Turns are its `step_finish` events, and an error before the first step (Ollama unreachable, a bad token) is a tool error. Ollama reports no cost, so the USD budget doesn't bound these runs; the turn and attempt caps do.

The fix prompt contains:

- the package, installed version, CVE ids and the fixed versions Trivy lists
- find where the version is set with `./gradlew dependencyInsight --dependency <artifact> --configuration runtimeClasspath`
- choose the smallest fixed version, on the same major version if one exists
- the files it may edit
- the usual fixes: a Spring Boot patch bump or a managed-version property such as `extra["tomcat.version"]` when Spring's BOM sets the version; the catalog version when the service declares it; a dependency constraint when another library pulls it in
- always run `./gradlew resolveAndLockAll --write-locks`, then `./gradlew build`
- never touch tests, the wrapper or CI files
- stop when the build passes, or explain why the fix can't be done

The repair prompt adds the failed check, failing tests, log tail and any new vulnerabilities from `verify.json`.

### image\_scan.py (verify job)

1. Runs in the verify job after `verify.py --all`, on the same patched checkout: `docker build -t <service>:candidate .`. Docker is already on the runner.
2. `trivy image --skip-db-update --skip-java-db-update --ignore-unfixed --format json <service>:candidate`.
3. Split the results. OS packages go to `os_findings` (needs human review: base image). Java libraries are compared with `verify.json`; any CVE the lockfile scan missed goes to `mismatches`.
4. It never fails the job; it only reports.

### report.py (open-pr job)

Builds `report.md` from `findings.json`, `verify.json`, `image-scan.json` and `result.json`. Statuses come from `verify.json`, never from `result.json`.

- **Fixed**: package, from → to, CVEs, commit
- **Needs human review**: the reason (out of attempts with the last failed check, no fix available, base image)
- **Checks**: tests before and after, `build-script-changed` flags, mismatches
- **Run**: model, attempts, cost, duration

## GitHub workflows

The pipeline runs centrally in `cve-autofix`. `autofix.yml` starts on a schedule or on `workflow_dispatch`, checks the requested services against a fixed list, and calls `autofix-service.yml` once per service, in parallel. That workflow holds the four jobs below. The services themselves only have their `ci.yml`.

| Job | Needs | Secrets and access | Does |
| --- | --- | --- | --- |
| run-scan | – | none | baseline, lockfile scan, `findings_count` output |
| fix | run-scan, only if `findings_count` isn't 0 | the chosen harness's only: `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` (claude-code), `OLLAMA_API_KEY` (opencode) | per-finding loop, patches |
| verify | run-scan, fix | none | `verify.py --all`, then `docker build` and `trivy image` |
| open-pr | fix, verify; only if a patch exists | `AUTOFIX_PAT` | report, push the branch, `gh pr create` |

Every job runs on `ubuntu-latest` and starts with the setup action, so each gets a fresh virtual machine with the same pinned tools.

Rules for every job:

- `permissions: contents: read` at the top of the workflow; no job gets more.
- `actions/checkout` with `persist-credentials: false`. Otherwise the token stays in `.git/config`, where the agent can read it.
- Every action pinned to a full commit SHA. The setup action and `autofix-service.yml` are local to cve-autofix, so they always run at the run's own commit.
- Trivy DB: run-scan saves its DB directory with `actions/cache` under a key containing the run id. Every later job restores that exact key and scans with `--skip-db-update --skip-java-db-update`, so a CVE published mid-run can't appear as "new".
- Gradle cache: `actions/cache` on `~/.gradle/caches` and `~/.gradle/wrapper`, keyed on the lockfile hash.

Because the repos are public, `autofix.yml` triggers only on `schedule` and `workflow_dispatch`, never on `pull_request`. A pull request, from a fork or not, can't start the pipeline or reach its secrets.

One-time setup:

1. Create a fine-grained personal access token limited to the mock repos, with Contents and Pull requests set to read and write and a short expiry. Store it as the secret `AUTOFIX_PAT` in cve-autofix.
2. open-pr pushes and runs `gh pr create` with that token. A PR opened with `GITHUB_TOKEN` wouldn't start the service's own `ci.yml`; one opened with the PAT does.
3. Store `ANTHROPIC_API_KEY` (or a subscription's `CLAUDE_CODE_OAUTH_TOKEN`) as a secret in cve-autofix, and for OpenCode the Ollama server's `OLLAMA_API_KEY` as a secret and its URL as the variable `OLLAMA_URL`. `autofix.yml` passes the secrets to `autofix-service.yml` explicitly (no `secrets: inherit`), and there each is referenced in one job only.
4. Protect `main` in each service: a PR is required and `ci.yml` must pass. The bot never merges.

The setup action (`.github/actions/setup/action.yml`) installs Java 21 with `actions/setup-java`, Python 3.12 with `actions/setup-python`, the pinned Trivy release (0.76.2) after checking its SHA-256, and Claude Code (2.1.332) or OpenCode (1.19.6) at an exact npm version (fix job only, the chosen harness). Docker and the GitHub CLI are already on `ubuntu-latest`. It also handles the Gradle cache: run-scan restores and saves it, every later job only restores it, so the agent's `~/.gradle` never becomes another run's cache. Trivy runs with `--skip-version-check --disable-telemetry`, so it contacts only the DB registries. It also raises Gradle's download retries in `~/.gradle/gradle.properties` (7 tries, 2 s doubling): hosted runners share IP addresses, and Maven Central answers 429 Too Many Requests when they download too much. Gradle retries a 429, but by default only 3 times within about 3 seconds. Without this, a rate-limited download could fail an agent attempt that was correct.

How the workflows work in practice:

- `autofix.yml` inputs: `services` (comma-separated, default `communication-service`), `harness` and `model` (dropdowns; the services job rejects a Claude model with opencode, an Ollama model with claude-code, and opencode without `OLLAMA_URL`), `max-attempts`, `budget-usd` (per service). A scheduled run fixes the services in `SCHEDULED_SERVICES`; every name must be in `KNOWN_SERVICES`, so a run can't be pointed at another repo. Runs don't overlap (`concurrency`).
- `autofix-service.yml` inputs: `service`, `branch` (default `main`: what run-scan checks out and the PR targets), `harness`, `model`, `ollama-url`, `max-attempts`, `budget-usd`. Its artifacts and Trivy DB cache key carry the service name, since every service's jobs share one run.
- Every job checks out the service (`<owner>/<service>`) and, separately, cve-autofix at the run's commit, and runs the setup action from that checkout. The services are public, so the run's own token can read them; only pushing needs the PAT.
- run-scan exports `findings_count` and `base_commit` (from `scan.py --github-output`). fix, verify and open-pr check out exactly `base_commit`.
- verify and open-pr apply `fix/patches/*.patch` to a fresh checkout with `git am`, so the commits are rebuilt from the patches alone.
- open-pr pushes `cve-autofix/run-<run id>-<attempt>` with the PAT (`gh auth setup-git`) and opens the PR in the service repo against `branch`. Until `report.py` (phase 6), the PR body is a short table written inline from `verify.json`, `result.json` and `findings.json`.
- verify runs only when fix wrote a patch, and open-pr only when verify passed.

## Mock services

Three Spring Boot services in the `agentic-computer-science` organization carry deliberately old dependencies, from easy to impossible; the Angular app is a stretch goal (phase 7). Each expected outcome is written down before the first run, in this table, so the evaluation can compare against it. The services themselves carry no hints: the agent reads the repo it fixes, so their READMEs don't list the planted vulnerabilities or expected outcomes, and no comment marks a planted version. For the same reason the fix job checks out only `autofix/` and `.github/actions/` of this repo (a sparse checkout): this plan, the README and the test fixtures never reach the runner the agent works on.

| Service | Planted dependency | Level | Expected outcome |
| --- | --- | --- | --- |
| communication-service | `commons-text` 1.9 in the message templates (Text4Shell, CVE-2022-42889) | 1: direct, no code change | Fixed in attempt 1 |
| communication-service | Spring Boot pinned to 4.0.0; its BOM brings 11 vulnerable packages (Tomcat, Spring Framework, Jackson, Logback, Log4j API) | 2: managed by Spring's BOM | Fixed by a 4.0.x plugin bump, plus a version property where 4.0.x doesn't reach the fix |
| payment-service | `commons-collections` 3.2.1 in the idempotency cache (CVE-2015-7501) | 1 | Fixed in attempt 1 |
| payment-service | SnakeYAML 1.33 used through `new Constructor(PaymentMethods.class)` (CVE-2022-1471) | 3: the fix needs a code change | Fixed after a repair attempt |
| customer-service | `log4j` 1.2.17 in the activity log | 4: no fixed version exists | Needs human review, no agent session |
| customer-service | H2 1.4.200: fixed only in 2.x, which removes `org.h2.api.TimestampWithTimeZone` that the repository reads | 4 | Reverted after 3 attempts |
| portal-frontend (stretch) | an npm transitive vulnerability; an Angular CVE fixed only in the next major | 1 and 4 | Fixed via `overrides`; needs human review |

Every service needs:

- Tests that exercise each planted library, at least one per dependency. Without them a breaking bump passes.
- A `resolveAndLockAll` task, as in Gradle's dependency-locking docs, so one command rewrites every lockfile.
- A multi-stage `Dockerfile`: build on `eclipse-temurin:21-jdk`, run on `eclipse-temurin:21-jre` pinned to an older digest, so the image scan has base-image CVEs to report.
- Each planted version checked with Trivy before relying on it, since the DB decides the fixed versions. The phase 1 scans are in `tests/fixtures/<service>-trivy.json`.

Findings from phase 1 that shape the plants:

- Log4Shell can't be planted: Spring Boot 4 registers a Log4j `PropertySource` that needs log4j-api 2.24 or later, and log4j-core 2.14.1 fails to start against it. payment-service's level-1 plant is `commons-collections` 3.2.1 instead.
- SnakeYAML 1.33 runs under Spring Boot 4 as long as the service uses `application.properties`, not `application.yml`.
- payment-service declares SnakeYAML with an explicit version, which overrides the 2.x version Spring's BOM manages.
- Trivy lists `2.0` as the fixed version of `log4j:log4j` for CVE-2023-26464, but that is Log4j 2, a different artifact. So `scan.py` marks a package `no-fix` when any of its CVEs has no fixed version, since a finding counts as fixed only when all its CVEs are gone.
- Trivy writes several fixed versions as one string (`"11.0.15, 10.1.50, 9.0.113"`); `trivy.py` splits them.

## Implementation phases

Phases 0–6 lead to the 13 December milestone; phases 7–9 are sprint 2. Run each phase as one Claude Code session in plan mode, review its plan, let it implement, and commit when "done when" holds.

Use the same opening prompt for every phase:

> Read `docs/PLAN.md` and `CLAUDE.md`. Implement phase N only. First show me your plan: the files you'll create or change, and how you'll check each "done when" item. Don't start other phases.

### Phase 0 · Skeleton (29 Nov)

- Create `cve-autofix` with the layout above, `CLAUDE.md`, pytest, and `contracts.py` with dataclasses for every JSON file.
- Done when: `pytest` passes and each example from Data contracts round-trips through `contracts.py`.

### Phase 1 · First mock service (30 Nov – 1 Dec)

- communication-service, payment-service and customer-service, each shaped like a Spring Initializr project: Gradle Kotlin DSL, Java 21, Spring Boot 4.x, Spring Web MVC. Add the version catalog, dependency locking, `resolveAndLockAll`, the plants from Mock services with their tests, the `Dockerfile` and `ci.yml`.
- Done when: `./gradlew build` passes in each service, and Trivy run by hand lists the planted CVEs. Save that JSON as `tests/fixtures/<service>-trivy.json` in `cve-autofix`.

### Phase 2 · verify.py (2–3 Dec)

- `gradle.py`, `trivy.py` (run, parse, compare), the diff helpers in `gitops.py`, and `cli/verify.py`.
- Done when, on a communication-service clone: the untouched tree fails `--finding` (CVE still there); a hand-made correct bump passes; a bump plus a deleted test fails `diff_scope`; a version edit in the wrong place fails the re-scan; a disabled test task fails the test count; a correct bump plus an added old, vulnerable library fails the re-scan with it under `new_vulnerabilities`. Parser unit tests use the fixtures.

### Phase 3 · scan.py (4 Dec)

- Baseline, grouping per package with all fixed versions, `no-fix` detection, `findings.json`, the `findings_count` output.
- Done when: on communication-service it lists the planted findings with their CVEs and fixed versions, and `baseline.json` matches a manual `./gradlew build`.

The `scan-verify` workflow (added with phase 3) runs `pytest`, then run-scan and verify for each mock service on its untouched `main`, passing the files as artifacts and the Trivy DB through `actions/cache`. It runs on `workflow_dispatch` and on pull requests that touch `autofix/`. Phase 5 replaces its inline Trivy install with the setup action.

### Phase 4 · orchestrator.py and the agent (5–7 Dec)

- `agent.py`, both prompts, the loop, commits, revert, patches, `result.json`. Run it locally against a communication-service clone before any CI.
- Done when: a local run with Opus 5.5 fixes the level 1–2 plants, one commit each, and a forced failure (max attempts 1 on a hard case) ends reverted with a clean tree.

Status: the loop was checked on a communication-service clone with real Gradle, Trivy and verify.py, with a scripted stand-in in place of `claude`. A correct commons-text bump ended fixed, with one commit and one patch. An edit under `src/test/` with `--max-attempts 1` ended reverted, with the tree clean at the base commit. The run with Opus 5.5 still needs `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`. In a Claude Code cloud environment neither can be a network secret, only an environment variable.

### Phase 5 · Setup action and workflows (8–10 Dec)

- The setup action, `autofix.yml` and `autofix-service.yml` with run-scan, fix, verify and open-pr, and the secrets in cve-autofix.
- Done when: `workflow_dispatch` of `autofix.yml` for communication-service opens a PR there, the service's `ci.yml` runs on it, and only the fix job references the API key.

The `scan-verify` smoke test now gets its tools from the setup action, and runs on PRs that change it.

### Phase 6 · Image scan and report (11–12 Dec)

- The image step in the verify job (`image_scan.py`), `report.py`, and payment-service as the second service (added to `SCHEDULED_SERVICES`).
- Done when: both services get a PR whose report has Fixed, Needs human review (including base-image CVEs) and Checks sections. This is the 13 December milestone.

### Phase 7 · Remaining services, Angular as a stretch goal (14–20 Dec)

- customer-service (built in phase 1) through the whole pipeline (added to `SCHEDULED_SERVICES`): its level-4 cases.
- Stretch, only if phase 6 landed early: portal-frontend and `npm.py`. Scan `package-lock.json`, fix with `npm install`, `overrides` or `ng update` within the same major, verify with `ng build` and `ng test`.

### Phase 8 · Evaluation (21 Dec – 4 Jan)

- As described in Sprint 2 below.

### Phase 9 · Report and demo (5–11 Jan)

- ERK report, and a 10-minute demo on a fresh run: scan, the pipeline running, the PR.

## CLAUDE.md for cve-autofix

Put this file in the repo root in phase 0; Claude Code reads it at the start of every session.

```markdown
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
- Pin versions: actions by commit SHA, Trivy (with checksum) and Claude Code
  by exact version.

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
```

## Sprint 2: evaluation

The evaluation runs the same services with each model and compares measured outcomes; it never opens PRs.

- **No-push mode:** an input to `autofix.yml` (or the scripts run locally) that stops after the verify job, image scan included, and uploads every JSON file.
- **Frozen inputs:** each service at a tagged commit, and one Trivy DB snapshot saved once and reused with `--skip-db-update`, so every run sees the same findings.
- **Matrix:** `claude-opus-5-5`, `claude-sonnet-5-5` and `claude-haiku-5-5` × 3 services × 3 repetitions, since runs aren't deterministic.
- **Metrics per run**, from `verify.json` and `result.json`: fix rate (verified fixed ÷ fixable findings), build pass rate, needs-human-review share, false successes (sessions that ended "done" but failed verify), attempts per fix, cost and time per finding.
- **Expected outcomes:** each result compared with the table in Mock services.
- **eval.py** collects the artifacts into one CSV for the report's tables.
- **Optional:** recipe reuse across services, a fix decided once and then applied and verified in each service.

## Risks and open questions

The riskiest item is the level-3 and level-4 plants: they only work if the chosen libraries behave as expected under Spring Boot 4, so check them first in phases 1 and 7.

| Risk | Fallback |
| --- | --- |
| Spring Boot 4 won't start with SnakeYAML 1.33 | Checked in phase 1: it starts with `application.properties` |
| A managed-version property doesn't change `gradle.lockfile` | Checked in phase 1: `extra["tomcat.version"] = "11.0.25"` plus `resolveAndLockAll` moves all three Tomcat artifacts, and the build passes |
| The agent edits `build.gradle.kts` to hide failures | Forbidden paths, the test-count and test-failure checks, and the `build-script-changed` flag in the report |
| Runaway agent cost | Turn cap, per-session timeout, run budget |
| Trivy can't identify some jars in the image | Listed as mismatches in the report, not counted as findings |
| Gradle plus Docker too slow on hosted runners | Gradle cache first, then stagger the services' schedules |
| The personal access token leaks or expires mid-project | Limited to the mock repos, short expiry, used only in open-pr; switch to a GitHub App if it becomes a problem |

Open questions:

- [x] Which library fills the level-4 "major-only fix" slot? H2 1.4.200, checked with Trivy in phase 1.
- [ ] A strong model may port customer-service to H2 2.x (`OffsetDateTime` instead of `TimestampWithTimeZone`) and fix it after all. The evaluation records that as better than expected, not as an error.
