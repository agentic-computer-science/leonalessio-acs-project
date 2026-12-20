"""orchestrator.py: the fix loop. One agent session per finding, verify.py decides.

    python -m autofix.cli.orchestrator --repo service/ --scan-dir scan/ --out fix/ \
        [--model claude-opus-5-5] [--max-attempts 3] [--budget-usd 20]
    python -m autofix.cli.orchestrator ... --harness opencode --model qwen3.5:4b \
        --ollama-url http://localhost:11434

For each fixable finding, highest severity first: re-scan (an earlier fix may
have removed it), run the agent, run `verify.py --finding`, and commit on a
pass. A failed check resumes the session with the repair prompt; after the
last attempt the finding is reverted. Writes <out>/patches/*.patch,
<out>/result.json, and every attempt's verify.json under <out>/attempts/.

The checkout must be clean and at the scan's base commit, and --out must be
outside it. Claude Code authenticates with ANTHROPIC_API_KEY or, if that
isn't set, a subscription's CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`);
OpenCode sends OLLAMA_API_KEY to Ollama if it is set. Exit codes: 0 the loop
ran (see result.json for each finding), 2 tool error.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from autofix import agent, gitops, gradle, trivy
from autofix import opencode as opencode_harness
from autofix.contracts import (
    FINDINGS_PATH, SEVERITY_ORDER, Check, ContractError, ExitCode, Finding,
    FindingResult, Findings, FixResult, Session, VerifyResult, load, save,
)
from autofix.proc import ToolError, log, run

VERIFY_EXTRA_TIMEOUT = 15 * 60  # on top of the build timeout: git, the re-scan
ALLOWED_FILES = ", ".join(f"`{p}`" for p in gitops.ALLOWED)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="orchestrator", description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True, type=Path, help="service checkout, clean, at the base commit")
    p.add_argument("--scan-dir", required=True, type=Path,
                   help="run-scan's files: findings.json, baseline.json, trivy-before.json")
    p.add_argument("--out", required=True, type=Path, help="fix directory: patches/, result.json")
    p.add_argument("--harness", choices=agent.HARNESSES, default="claude-code")
    p.add_argument("--model", help=f"Claude model for claude-code (default {agent.DEFAULT_MODEL}), "
                                   "Ollama model for opencode (required)")
    p.add_argument("--ollama-url", help="Ollama server for opencode, e.g. http://localhost:11434")
    p.add_argument("--max-attempts", type=int, default=3, help="agent attempts per finding")
    p.add_argument("--max-turns", type=int, default=agent.MAX_TURNS, help="turn cap per session")
    p.add_argument("--session-timeout", type=float, default=agent.SESSION_TIMEOUT, help="seconds")
    p.add_argument("--budget-usd", type=float, default=20.0,
                   help="stop starting sessions once the run has cost this much")
    p.add_argument("--only", metavar="ID", action="append",
                   help="work on these finding ids only (repeatable); the others are left out")
    p.add_argument("--claude", default="claude", help="claude executable")
    p.add_argument("--opencode", default="opencode", help="opencode executable")
    p.add_argument("--trivy", default="trivy", help="trivy executable")
    p.add_argument("--trivy-cache-dir", type=Path, help="Trivy cache with run-scan's DB")
    p.add_argument("--build-timeout", type=float, default=gradle.BUILD_TIMEOUT, help="seconds")
    args = p.parse_args(argv)
    if args.max_attempts < 1:
        p.error("--max-attempts must be at least 1")
    claude_model = (args.model or "").startswith("claude-")
    if args.harness == "claude-code":
        args.model = args.model or agent.DEFAULT_MODEL
        if not args.model.startswith("claude-"):
            p.error(f"claude-code runs Claude models only, not {args.model}")
        if args.ollama_url:
            p.error("--ollama-url is for --harness opencode")
    else:
        if not args.model or claude_model:
            p.error("--harness opencode needs an Ollama model (--model), not a Claude model")
        if not args.ollama_url:
            p.error("--harness opencode needs --ollama-url")
    return args


def slug(finding_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9.]+", "-", finding_id).strip("-")


def commit_message(finding: Finding, new_versions: list[str]) -> str:
    to = ", ".join(new_versions) if new_versions else "removed"
    cves = ", ".join(c.id for c in finding.cves)
    return f"fix(deps): bump {finding.package} {finding.installed_version} -> {to} ({cves})"


def failure_details(result: VerifyResult) -> tuple[str, str, str]:
    """The failed check's name, its one-line reason, and the details for the repair prompt."""
    check: Check | None = next((c for c in result.checks if c.passed is False), None)
    if check is None:
        return "unknown", "verify.py failed without a failed check.", ""
    parts: list[str] = []
    if check.files:
        parts.append("Files changed outside the allowed set (undo these changes):\n"
                     + "\n".join(f"- `{p}`" for p in check.files))
    if check.tests is not None:
        t = check.tests
        parts.append(f"Tests: {t.total} ran, {t.failed} failed, {t.skipped} skipped.")
    if check.failing_tests:
        parts.append("Failing tests (fix the code under `src/main/`, not the tests):\n"
                     + "\n".join(f"- `{n}`" for n in check.failing_tests))
    if result.new_vulnerabilities:
        parts.append("New HIGH or CRITICAL vulnerabilities your change brought in:\n" + "\n".join(
            f"- {v.cve} ({v.severity}) in `{v.package}` {v.installed_version}"
            for v in result.new_vulnerabilities))
    still = [s for s in result.findings if s.remaining_cves]
    if check.name == "rescan" and still:
        parts.append("Still in `gradle.lockfile` after your change: " + ", ".join(still[0].remaining_cves)
                     + ". Check that the new version is on `runtimeClasspath` and that the lockfile was rewritten.")
    if check.log_tail:
        parts.append("Last lines of `./gradlew build`:\n\n```\n" + check.log_tail + "\n```")
    details = "".join(f"\n{p}\n" for p in parts)
    return check.name, check.reason or "", details


@dataclass
class Loop:
    args: argparse.Namespace
    findings: Findings
    base: str
    auth: str  # agent.Auth for claude-code, "api-key" or "none" for opencode
    spent_usd: float = 0.0
    results: list[FindingResult] = field(default_factory=list)

    def run(self) -> None:
        order = sorted(self.findings.findings, key=lambda f: -SEVERITY_ORDER[f.max_severity])
        if self.args.only:
            order = [f for f in order if f.id in self.args.only]
        for index, finding in enumerate(order, start=1):
            log(f"orchestrator: [{index}/{len(order)}] {finding.id} ({finding.max_severity}, {finding.status})")
            result = self.fix(finding, self.args.out / "attempts" / f"{index:02d}-{slug(finding.id)}")
            log(f"orchestrator: {finding.id}: {result.status}" + (f" ({result.reason})" if result.reason else ""))
            self.results.append(result)

    def fix(self, finding: Finding, work: Path) -> FindingResult:
        result = FindingResult(id=finding.id, status="no-fix", attempts=0, sessions=[],
                               last_failed_check=None, fixed_version=None, commit=None)
        if finding.status == "no-fix":
            result.reason = "Trivy lists no fixed version for at least one CVE"
            return result

        # An earlier fix in this run may already have removed this finding.
        if gitops.head(self.args.repo) != self.base and not self.still_vulnerable(finding, work):
            result.status = "fixed-by-earlier"
            return result

        snapshot = gitops.head(self.args.repo)
        session_id: str | None = None
        last: VerifyResult | None = None
        retried = False  # one retry per finding after a tool error (exit code 2)
        while result.attempts < self.args.max_attempts:
            remaining = self.args.budget_usd - self.spent_usd
            if remaining <= 0:
                self.end(result, snapshot, "skipped" if result.attempts == 0 else "reverted",
                         f"run budget of ${self.args.budget_usd:.2f} spent")
                return result
            prompt = self.prompt(finding, last, result.attempts + 1)
            try:
                session = agent.run_session(
                    prompt, repo=self.args.repo, model=self.args.model, max_turns=self.args.max_turns,
                    timeout=self.args.session_timeout, budget_usd=remaining, resume=session_id,
                    claude=self.args.claude, auth=self.auth,  # type: ignore[arg-type]
                    harness=self.args.harness, opencode=self.args.opencode, ollama_url=self.args.ollama_url,
                )
            except ToolError as e:
                if self.retry(result, snapshot, f"agent: {e}", retried):
                    retried = True
                    continue
                return result
            result.attempts += 1
            self.spent_usd += session.cost_usd
            agent.log_message(session)
            session_id = session.session_id
            record = Session(session_id=session.session_id, attempt=result.attempts, turns=session.turns,
                             cost_usd=session.cost_usd, seconds=session.seconds,
                             stop_reason=session.stop_reason, verified=None)
            result.sessions.append(record)

            try:
                last = self.verify(finding, work / f"attempt-{result.attempts}")
            except ToolError as e:
                # Not counted as an attempt's verdict: check the same edit again once.
                if not retried:
                    retried = True
                    log(f"orchestrator: verify tool error, retrying once: {e}")
                    try:
                        last = self.verify(finding, work / f"attempt-{result.attempts}")
                    except ToolError as e2:
                        self.end(result, snapshot, "error", f"verify: {e2}")
                        return result
                else:
                    self.end(result, snapshot, "error", f"verify: {e}")
                    return result
            record.verified = last.passed
            result.last_failed_check = last.failed_check
            if last.passed:
                versions = gradle.read_locked_versions(self.args.repo, finding.package)
                result.commit = gitops.commit_all(self.args.repo, commit_message(finding, versions))
                result.status = "fixed"
                result.fixed_version = ", ".join(versions) if versions else None
                return result
            log(f"orchestrator: attempt {result.attempts} failed {last.failed_check}")

        self.end(result, snapshot, "reverted",
                 f"out of attempts ({result.attempts}); last failed check: {result.last_failed_check}")
        return result

    def retry(self, result: FindingResult, snapshot: str, error: str, retried: bool) -> bool:
        """After a tool error: True to retry once, False once the finding is recorded as an error."""
        if not retried:
            log(f"orchestrator: tool error, retrying once: {error}")
            return True
        self.end(result, snapshot, "error", error)
        return False

    def end(self, result: FindingResult, snapshot: str, status: str, reason: str) -> None:
        gitops.revert_to(self.args.repo, snapshot)
        result.status = status  # type: ignore[assignment]
        result.reason = reason

    def prompt(self, finding: Finding, last: VerifyResult | None, attempt: int) -> str:
        common = dict(package=finding.package, fixed_versions=", ".join(f"`{v}`" for v in finding.fixed_versions),
                      allowed_files=ALLOWED_FILES)
        if last is None:
            return agent.render(
                "fix", **common,
                installed_version=finding.installed_version,
                artifact=finding.package.split(":")[-1],
                cves="\n".join(f"  - {c.id} ({c.severity})" for c in finding.cves),
            )
        failed_check, reason, details = failure_details(last)
        return agent.render("repair", **common, attempt=str(attempt), max_attempts=str(self.args.max_attempts),
                            failed_check=failed_check, reason=reason, details=details)

    def still_vulnerable(self, finding: Finding, work: Path) -> bool:
        after = trivy.scan_fs(self.args.repo, work / "prescan.json",
                              trivy=self.args.trivy, cache_dir=self.args.trivy_cache_dir)
        return bool(trivy.remaining_cves(after, finding.package, [c.id for c in finding.cves]))

    def verify(self, finding: Finding, out: Path) -> VerifyResult:
        """Run verify.py as its own process: its verdict is the only one that counts."""
        cmd = [sys.executable, "-m", "autofix.cli.verify",
               "--repo", str(self.args.repo.resolve()), "--base", self.base,
               "--scan-dir", str(self.args.scan_dir.resolve()), "--finding", finding.id,
               "--out", str(out.resolve()), "--trivy", self.args.trivy,
               "--build-timeout", str(self.args.build_timeout)]
        if self.args.trivy_cache_dir is not None:
            cmd += ["--trivy-cache-dir", str(self.args.trivy_cache_dir.resolve())]
        completed = run(cmd, cwd=Path(__file__).resolve().parents[2],
                        timeout=self.args.build_timeout + VERIFY_EXTRA_TIMEOUT)
        for line in completed.output.splitlines():
            if line.startswith("verify:"):
                log(f"  {line}")
        if completed.returncode not in (ExitCode.PASSED, ExitCode.CHECK_FAILED):
            raise ToolError(f"verify.py exited with {completed.returncode}")
        try:
            return load(VerifyResult, out / "verify.json")
        except ContractError as e:
            raise ToolError(str(e)) from e


def _inside(path: Path, parent: Path) -> bool:
    return path.resolve().is_relative_to(parent.resolve())


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        findings = load(Findings, args.scan_dir / Path(FINDINGS_PATH).name)
        if _inside(args.out, args.repo) or _inside(args.scan_dir, args.repo):
            raise ToolError("--out and --scan-dir must be outside --repo, or they count as changes")
        base = gitops.resolve_commit(args.repo, findings.base_commit)
        if gitops.head(args.repo) != base:
            raise ToolError(f"{args.repo} is not at the scan's base commit {base}")
        if not gitops.is_clean(args.repo):
            raise ToolError(f"{args.repo} has uncommitted changes")
        if args.only and (unknown := set(args.only) - {f.id for f in findings.findings}):
            raise ToolError(f"--only: not in findings.json: {', '.join(sorted(unknown))}")
        auth = agent.auth_mode() if args.harness == "claude-code" else opencode_harness.auth_mode()
    except (ToolError, ContractError) as e:
        log(f"orchestrator: tool error: {e}")
        return ExitCode.TOOL_ERROR

    log(f"orchestrator: {args.harness}, model {args.model}, auth {auth}"
        + (f", Ollama at {args.ollama_url}" if args.ollama_url else "")
        + (" (costs are Claude Code's estimates; usage limits apply)" if auth == "subscription" else ""))
    loop = Loop(args=args, findings=findings, base=base, auth=auth)
    code = ExitCode.PASSED
    try:
        loop.run()
    except (ToolError, ContractError) as e:
        log(f"orchestrator: tool error, stopping the run: {e}")
        code = ExitCode.TOOL_ERROR
    finally:
        try:
            patches = gitops.format_patch(args.repo, base, args.out / "patches")
        except ToolError as e:
            log(f"orchestrator: format-patch failed: {e}")
            patches, code = [], ExitCode.TOOL_ERROR
        save(FixResult(harness=args.harness, model=args.model, auth=auth,  # type: ignore[arg-type]
                       findings=loop.results), args.out / "result.json")

    counts: dict[str, int] = {}
    for r in loop.results:
        counts[r.status] = counts.get(r.status, 0) + 1
    log(f"orchestrator: {', '.join(f'{n} {s}' for s, n in counts.items()) or 'no findings'}; "
        f"{len(patches)} patch(es); ${loop.spent_usd:.2f} spent")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
