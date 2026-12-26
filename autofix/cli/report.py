"""report.py (open-pr job): write the pull request's description.

    python -m autofix.cli.report --scan-dir scan/ --fix-dir fix/ \
        --verify-dir verify/ --out pr/report.md

Whether a finding is fixed comes from verify.json (`verify.py --all`), never
from result.json. result.json only adds the details: versions, commits,
reasons, attempts and cost.

Exit codes: 0 the report is written, 2 tool error (a file is missing or
invalid, or verify.py --all didn't pass, so there is nothing to propose).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from autofix.contracts import (
    Baseline, Check, ContractError, ExitCode, Finding, FindingResult, Findings, FixResult, TestCounts,
    VerifyResult, load,
)
from autofix.proc import ToolError, log

INTRO = (
    "CVE Auto-Fix updated these dependencies. All changes together passed verify.py: only allowed files "
    "changed, the build and tests pass, and a new scan found no new HIGH or CRITICAL vulnerability."
)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="report", description=__doc__.split("\n")[0])
    p.add_argument("--scan-dir", required=True, type=Path, help="has findings.json and baseline.json")
    p.add_argument("--fix-dir", required=True, type=Path, help="has result.json")
    p.add_argument("--verify-dir", required=True, type=Path, help="has verify.json from verify.py --all")
    p.add_argument("--out", required=True, type=Path, help="the Markdown file to write")
    return p.parse_args(argv)


def build_report(findings: list[Finding], baseline: Baseline, fix: FixResult, verify: VerifyResult) -> str:
    """The whole description, in Markdown."""
    fixed_ids = {s.id for s in verify.findings if s.status == "fixed"}
    results = {r.id: r for r in fix.findings}
    fixed = [(f, results.get(f.id)) for f in findings if f.id in fixed_ids]
    not_fixed = [(f, results.get(f.id)) for f in findings if f.id not in fixed_ids]
    sections = [
        INTRO,
        "## Fixed\n\n" + fixed_table(fixed),
        "## Needs human review\n\n" + review_list(not_fixed),
        "## Checks\n\n" + checks_list(baseline, verify.checks),
        "## Run\n\n" + run_summary(fix),
    ]
    return "\n\n".join(sections) + "\n"


def fixed_table(fixed: list[tuple[Finding, FindingResult | None]]) -> str:
    if not fixed:
        return "Nothing."
    rows = ["| Package | From | To | CVEs | Commit |", "| --- | --- | --- | --- | --- |"]
    for finding, result in fixed:
        if result is not None and result.status == "fixed":
            to, commit = result.fixed_version or "removed", (result.commit or "")[:7]
        else:
            to, commit = "fixed by another update", ""
        cves = ", ".join(c.id for c in finding.cves)
        rows.append(f"| `{finding.package}` | {finding.installed_version} | {to} | {cves} | {commit} |")
    return "\n".join(rows)


def review_list(not_fixed: list[tuple[Finding, FindingResult | None]]) -> str:
    if not not_fixed:
        return "Nothing."
    return "\n".join(
        f"- `{finding.package}` {finding.installed_version} ({finding.max_severity}): {review_reason(result)}"
        for finding, result in not_fixed
    )


def review_reason(result: FindingResult | None) -> str:
    """Why a finding is still open, on one line."""
    if result is None:
        return "not attempted"
    if result.status in ("fixed", "fixed-by-earlier"):
        return "fixed during the run, but vulnerable again in the final check"
    return " ".join((result.reason or result.status).split())


def checks_list(baseline: Baseline, checks: list[Check]) -> str:
    lines = [f"- Tests before: {_tests(baseline.tests)}"]
    lines += [f"- Tests after: {_tests(c.tests)}" for c in checks if c.tests is not None]
    if any("build-script-changed" in (c.flags or []) for c in checks):
        lines.append("- **`build.gradle.kts` was changed**: check that nothing in the build or tests was turned off")
    return "\n".join(lines)


def _tests(tests: TestCounts) -> str:
    return f"{tests.total} run, {tests.failed} failed, {tests.skipped} skipped"


def run_summary(fix: FixResult) -> str:
    sessions = [s for r in fix.findings for s in r.sessions]
    cost = f"${sum(s.cost_usd for s in sessions):.2f}"
    if fix.harness == "opencode":
        cost = "not reported by Ollama"
    elif fix.auth == "subscription":
        cost += " (estimate: a subscription was used)"
    return "\n".join([
        f"- Agent: {fix.harness}, model `{fix.model}`",
        f"- Attempts: {len(sessions)}",
        f"- Cost: {cost}",
        f"- Agent time: {sum(s.seconds for s in sessions) / 60:.0f} min",
    ])


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        findings = load(Findings, args.scan_dir / "findings.json").findings
        baseline = load(Baseline, args.scan_dir / "baseline.json")
        fix = load(FixResult, args.fix_dir / "result.json")
        verify = load(VerifyResult, args.verify_dir / "verify.json")
        if verify.mode != "all" or not verify.passed:
            raise ToolError("verify.json is not from a passed `verify.py --all`")
    except (ToolError, ContractError) as e:
        log(f"report: tool error: {e}")
        return ExitCode.TOOL_ERROR

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(build_report(findings, baseline, fix, verify), encoding="utf-8")
    log(f"report: wrote {args.out}")
    return ExitCode.PASSED


if __name__ == "__main__":
    raise SystemExit(main())
