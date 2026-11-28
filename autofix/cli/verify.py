"""verify.py: decide whether the changes since the base commit count as a fix.

    python -m autofix.cli.verify --repo . --base <sha> --scan-dir scan/ \
        (--finding <id> | --all) --out verify/

Checks, in order: diff scope, build and tests, re-scan. With --finding the
first failed check stops the run; with --all every check runs. Writes
<out>/verify.json (and the re-scan's <out>/trivy-after.json).

Exit codes: 0 passed, 1 a check failed, 2 tool error.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from autofix import gitops, gradle, trivy
from autofix.contracts import (
    BASELINE_PATH, FINDINGS_PATH, TRIVY_BEFORE_PATH,
    Baseline, Check, ContractError, ExitCode, Finding, Findings, FindingStatus,
    NewVulnerability, VerifyResult, load, save,
)
from autofix.proc import ToolError, log


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="verify", description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True, type=Path, help="service checkout")
    p.add_argument("--base", required=True, help="commit the run started from")
    p.add_argument("--scan-dir", required=True, type=Path,
                   help="run-scan's files: findings.json, baseline.json, trivy-before.json")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--finding", metavar="ID", help="verify one finding (fix loop)")
    mode.add_argument("--all", action="store_true", help="verify every finding (verify job)")
    p.add_argument("--out", required=True, type=Path, help="directory for verify.json")
    p.add_argument("--trivy", default="trivy", help="trivy executable")
    p.add_argument("--trivy-cache-dir", type=Path, help="Trivy cache with run-scan's DB")
    p.add_argument("--build-timeout", type=float, default=gradle.BUILD_TIMEOUT, help="seconds")
    return p.parse_args(argv)


def _scan_file(scan_dir: Path, artifact_path: str) -> Path:
    # Contract paths are "scan/<name>"; --scan-dir is that "scan" directory.
    return scan_dir / Path(artifact_path).name


def verify(args: argparse.Namespace) -> VerifyResult:
    baseline = load(Baseline, _scan_file(args.scan_dir, BASELINE_PATH))
    findings = load(Findings, _scan_file(args.scan_dir, FINDINGS_PATH)).findings
    before = trivy.load_report(_scan_file(args.scan_dir, TRIVY_BEFORE_PATH))
    if args.finding is not None:
        targets = [f for f in findings if f.id == args.finding]
        if not targets:
            raise ToolError(f"finding {args.finding!r} is not in findings.json")
    else:
        targets = findings
    stop_early = args.finding is not None
    base = gitops.resolve_commit(args.repo, args.base)

    checks: list[Check] = []
    statuses: list[FindingStatus] = []
    new: list[NewVulnerability] = []

    def failed() -> bool:
        return stop_early and any(c.passed is False for c in checks)

    # 1. Diff scope
    scope = gitops.check_diff_scope(gitops.changed_files(args.repo, base))
    checks.append(Check(
        name="diff_scope", passed=scope.passed,
        reason=None if scope.passed else f"changed outside the allowed files: {', '.join(scope.files)}",
        flags=scope.flags, files=scope.files or None,
    ))

    # 2. Build and tests
    if failed():
        checks.append(Check(name="build_and_tests", passed=None))
    else:
        checks.append(_build_check(args, baseline))

    # 3. Re-scan
    if failed():
        checks.append(Check(name="rescan", passed=None))
    else:
        after = trivy.scan_fs(args.repo, args.out / "trivy-after.json",
                              trivy=args.trivy, cache_dir=args.trivy_cache_dir)
        new = [NewVulnerability(cve=v.cve, package=v.package, installed_version=v.installed_version,
                                severity=v.severity)
               for v in trivy.new_vulnerabilities(before, after)]
        statuses = [_status(f, after) for f in targets]
        reasons = []
        if new:
            reasons.append("new vulnerabilities: " + ", ".join(f"{v.cve} in {v.package}" for v in new))
        if stop_early and statuses[0].remaining_cves:
            reasons.append("still vulnerable: " + ", ".join(statuses[0].remaining_cves))
        checks.append(Check(name="rescan", passed=not reasons, reason="; ".join(reasons) or None))

    failed_check = next((c.name for c in checks if c.passed is False), None)
    return VerifyResult(
        mode="finding" if stop_early else "all",
        finding_id=args.finding,
        passed=failed_check is None,
        failed_check=failed_check,
        checks=checks,
        findings=statuses,
        new_vulnerabilities=new,
    )


def _build_check(args: argparse.Namespace, baseline: Baseline) -> Check:
    result = gradle.build(args.repo, timeout=args.build_timeout)
    if result.tests.failed:  # also with ignoreFailures, which leaves the exit code at 0
        reason = f"{result.tests.failed} test(s) failed"
    elif not result.ok:
        reason = f"./gradlew build exited with {result.exit_code}"
    elif result.tests.total < baseline.tests.total:
        reason = f"{result.tests.total} tests ran, the baseline ran {baseline.tests.total}"
    else:
        reason = None
    passed = reason is None
    return Check(
        name="build_and_tests", passed=passed, reason=reason, tests=result.tests,
        failing_tests=result.failing_tests or None,
        log_tail=None if passed else result.log_tail,
    )


def _status(finding: Finding, after: list[trivy.Vulnerability]) -> FindingStatus:
    remaining = trivy.remaining_cves(after, finding.package, [c.id for c in finding.cves])
    return FindingStatus(id=finding.id, status="still-vulnerable" if remaining else "fixed",
                         remaining_cves=remaining)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = verify(args)
    except (ToolError, ContractError) as e:
        log(f"verify: tool error: {e}")
        return ExitCode.TOOL_ERROR
    save(result, args.out / "verify.json")
    for c in result.checks:
        state = {True: "passed", False: "FAILED", None: "not run"}[c.passed]
        log(f"verify: {c.name}: {state}" + (f" ({c.reason})" if c.reason else ""))
    log(f"verify: {'passed' if result.passed else 'failed'}")
    return ExitCode.PASSED if result.passed else ExitCode.CHECK_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
