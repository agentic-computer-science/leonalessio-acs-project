"""scan.py (run-scan job): baseline build, lockfile scan, one finding per package.

    python -m autofix.cli.scan --repo . --out scan/ [--trivy trivy] \
        [--trivy-cache-dir DIR] [--github-output FILE]

1. Record the base commit and build the untouched service once; write
   baseline.json. A failing baseline stops the run (exit 1): fixing a broken
   service measures nothing.
2. Download the Trivy DB and Java DB. Only this job updates them.
3. Scan the lockfiles into trivy-before.json.
4. Group the results per package into findings.json.
5. With --github-output, append findings_count=<fixable findings> and
   base_commit=<sha> to it.

Exit codes: 0 passed, 1 the baseline build failed, 2 tool error.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from autofix import gitops, gradle, trivy
from autofix.contracts import (
    BASELINE_PATH, FINDINGS_PATH, FINDINGS_SCHEMA, TRIVY_BEFORE_PATH,
    Baseline, ContractError, ExitCode, Findings, save,
)
from autofix.proc import ToolError, log


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="scan", description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True, type=Path, help="untouched service checkout")
    p.add_argument("--out", required=True, type=Path, help="directory for the scan/ files")
    p.add_argument("--service", help="service name for findings.json (default: the repo directory name)")
    p.add_argument("--trivy", default="trivy", help="trivy executable")
    p.add_argument("--trivy-cache-dir", type=Path, help="where Trivy keeps its DBs")
    p.add_argument("--github-output", type=Path, help="file to append findings_count=N and base_commit=<sha> to")
    p.add_argument("--build-timeout", type=float, default=gradle.BUILD_TIMEOUT, help="seconds")
    return p.parse_args(argv)


def _out_file(out: Path, artifact_path: str) -> Path:
    return out / Path(artifact_path).name


def scan(args: argparse.Namespace) -> int:
    repo = args.repo
    base = gitops.resolve_commit(repo, "HEAD")
    dirty = gitops.changed_files(repo, base)
    if dirty:
        raise ToolError(f"the checkout isn't clean: {', '.join(dirty[:10])}")

    gradle_version, java_version = gradle.versions(repo)
    result = gradle.build(repo, timeout=args.build_timeout)
    build_ok = result.ok and result.tests.failed == 0
    save(Baseline(base_commit=base, build_ok=build_ok, tests=result.tests,
                  gradle_version=gradle_version, java_version=java_version),
         _out_file(args.out, BASELINE_PATH))
    log(f"scan: baseline {'passed' if build_ok else 'FAILED'}: {result.tests.total} tests, "
        f"{result.tests.failed} failed, {result.tests.skipped} skipped")
    if not build_ok:
        log(result.log_tail)
        return ExitCode.CHECK_FAILED

    trivy.download_dbs(args.trivy_cache_dir, trivy=args.trivy)
    vulns = trivy.scan_fs(repo, _out_file(args.out, TRIVY_BEFORE_PATH),
                          trivy=args.trivy, cache_dir=args.trivy_cache_dir)
    findings = trivy.group_findings(vulns)
    save(Findings(schema=FINDINGS_SCHEMA, repo=args.service or repo.resolve().name, base_commit=base,
                  trivy_version=trivy.version(args.trivy), findings=findings),
         _out_file(args.out, FINDINGS_PATH))

    fixable = sum(f.status == "fixable" for f in findings)
    for f in findings:
        log(f"scan: {f.status:8} {f.max_severity:8} {f.package} {f.installed_version} "
            f"({len(f.cves)} CVEs) -> {', '.join(f.fixed_versions) or 'no fix'}")
    log(f"scan: {len(findings)} findings, {fixable} fixable")
    if args.github_output is not None:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            fh.write(f"findings_count={fixable}\nbase_commit={base}\n")
    return ExitCode.PASSED


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return scan(args)
    except (ToolError, ContractError) as e:
        log(f"scan: tool error: {e}")
        return ExitCode.TOOL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
