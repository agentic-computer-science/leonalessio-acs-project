"""Trivy: run a lockfile scan, parse its JSON, compare two scans."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from autofix.contracts import SEVERITY_ORDER, Cve, Finding
from autofix.proc import ToolError, log, run

SCAN_TIMEOUT = 10 * 60
NEW_VULNERABILITY_SEVERITIES = ("HIGH", "CRITICAL")
# Trivy reaches only the DB registries: no update check, no usage data.
QUIET = ["--quiet", "--skip-version-check", "--disable-telemetry"]


@dataclass(frozen=True)
class Vulnerability:
    package: str  # e.g. "org.apache.commons:commons-text"
    installed_version: str
    cve: str
    severity: str
    fixed_versions: tuple[str, ...]  # empty when Trivy lists no fix
    target: str = ""  # the scanned file, e.g. "gradle.lockfile"
    ecosystem: str = ""  # Trivy's result type, e.g. "gradle"

    @property
    def key(self) -> tuple[str, str]:
        return (self.package, self.cve)


def split_fixed_versions(value: str | None) -> tuple[str, ...]:
    """Trivy writes several fixed versions as one string: "11.0.15, 10.1.50"."""
    if not value:
        return ()
    return tuple(v.strip() for v in value.split(",") if v.strip())


def parse_report(data: dict) -> list[Vulnerability]:
    """All vulnerabilities in a `trivy --format json` report, in report order."""
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ToolError("not a Trivy JSON report")
    found = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            found.append(Vulnerability(
                package=v["PkgName"],
                installed_version=v["InstalledVersion"],
                cve=v["VulnerabilityID"],
                severity=v.get("Severity", "UNKNOWN"),
                fixed_versions=split_fixed_versions(v.get("FixedVersion")),
                target=result.get("Target", ""),
                ecosystem=result.get("Type", ""),
            ))
    return found


def load_report(path: str | Path) -> list[Vulnerability]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ToolError(f"{path}: {e}") from e
    try:
        return parse_report(data)
    except KeyError as e:
        raise ToolError(f"{path}: vulnerability without {e}") from e


def version(trivy: str = "trivy") -> str:
    """The version `trivy --version` reports, e.g. "0.76.2"."""
    result = run([trivy, "--version"], cwd=".", timeout=60)
    for line in result.output.splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    raise ToolError(f"{trivy} --version: no version in output")


def download_dbs(cache_dir: str | Path | None, *, trivy: str = "trivy", timeout: float = SCAN_TIMEOUT) -> None:
    """Download the vulnerability DB and the Java DB. Only run-scan does this."""
    cache = ["--cache-dir", str(Path(cache_dir).resolve())] if cache_dir is not None else []
    for flag in ("--download-db-only", "--download-java-db-only"):
        result = run([trivy, "image", *QUIET, flag, *cache], cwd=".", timeout=timeout)
        if result.returncode != 0:
            raise ToolError(f"trivy {flag} failed: {result.output.strip()[-2000:]}")


def scan_fs(
    repo: str | Path,
    output: str | Path,
    *,
    trivy: str = "trivy",
    cache_dir: str | Path | None = None,
    update_db: bool = False,
    timeout: float = SCAN_TIMEOUT,
) -> list[Vulnerability]:
    """Scan the repo's lockfiles, save the JSON report to `output` and parse it.

    By default the DB is not updated, so every scan in a run sees the same
    data as run-scan's `trivy-before.json`.
    """
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    args = [trivy, "fs", *QUIET, "--scanners", "vuln", "--format", "json", "--output", str(output),
            "--skip-dirs", "build", "--skip-dirs", ".gradle"]
    if cache_dir is not None:
        args += ["--cache-dir", str(Path(cache_dir).resolve())]
    if not update_db:
        args += ["--skip-db-update", "--skip-java-db-update"]
    result = run([*args, "."], cwd=repo, timeout=timeout)
    if result.returncode != 0:
        raise ToolError(f"trivy failed ({result.returncode}): {result.output.strip()[-2000:]}")
    return load_report(output)


def new_vulnerabilities(
    before: list[Vulnerability],
    after: list[Vulnerability],
    severities: tuple[str, ...] = NEW_VULNERABILITY_SEVERITIES,
) -> list[Vulnerability]:
    """CVEs of the given severities in `after` whose (package, CVE) isn't in `before`.

    A package's version is not part of the key: a bump that leaves a CVE in
    place doesn't make it new.
    """
    known = {v.key for v in before}
    seen = set()
    new = []
    for v in after:
        if v.severity in severities and v.key not in known and v.key not in seen:
            seen.add(v.key)
            new.append(v)
    return new


def remaining_cves(after: list[Vulnerability], package: str, cves: list[str]) -> list[str]:
    """The given CVEs that `after` still lists for `package`."""
    wanted = set(cves)
    return sorted({v.cve for v in after if v.package == package and v.cve in wanted})


SUPPORTED_ECOSYSTEMS = ("gradle", "npm")


def version_key(version: str) -> tuple:
    """Sort key that orders 9.0.113 < 10.1.50 < 11.0.15, and 2.0.202 < 2.0.1000."""
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in re.findall(r"\d+|[A-Za-z]+", version))


def group_findings(vulns: list[Vulnerability]) -> list[Finding]:
    """One finding per package, with all its CVEs and every fixed version Trivy lists.

    Fixed versions are kept as Trivy writes them, sorted from lowest to highest.

    A package is `no-fix` when any of its CVEs has no fixed version: the
    finding counts as fixed only once all its CVEs are gone, so it can't be.
    Findings come out highest severity first.
    """
    groups: dict[tuple[str, str, str], list[Vulnerability]] = {}
    for v in vulns:
        if v.ecosystem not in SUPPORTED_ECOSYSTEMS:
            log(f"trivy: skipping {v.package} ({v.cve}): unsupported type {v.ecosystem!r}")
            continue
        groups.setdefault((v.ecosystem, v.package, v.installed_version), []).append(v)

    versions_per_package: dict[tuple[str, str], int] = {}
    for ecosystem, package, _ in groups:
        versions_per_package[(ecosystem, package)] = versions_per_package.get((ecosystem, package), 0) + 1

    findings = []
    for (ecosystem, package, installed), group in groups.items():
        cves: dict[str, str] = {}
        fixed: list[str] = []
        no_fix = False
        for v in group:
            severity = v.severity if v.severity in SEVERITY_ORDER else "UNKNOWN"
            if v.cve not in cves or SEVERITY_ORDER[severity] > SEVERITY_ORDER[cves[v.cve]]:
                cves[v.cve] = severity
            fixed += [f for f in v.fixed_versions if f not in fixed]
            no_fix = no_fix or not v.fixed_versions
        ordered = sorted(cves.items(), key=lambda kv: (-SEVERITY_ORDER[kv[1]], kv[0]))
        finding_id = f"{ecosystem}:{package}"
        if versions_per_package[(ecosystem, package)] > 1:
            finding_id += f"@{installed}"
        findings.append(Finding(
            id=finding_id,
            ecosystem=ecosystem,
            package=package,
            installed_version=installed,
            fixed_versions=sorted(fixed, key=version_key),
            cves=[Cve(id=cve, severity=sev) for cve, sev in ordered],
            max_severity=ordered[0][1],
            source_file=group[0].target,
            status="no-fix" if no_fix else "fixable",
        ))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.max_severity], f.id))
    return findings

