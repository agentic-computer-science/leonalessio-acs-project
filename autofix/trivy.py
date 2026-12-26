"""Trivy: run a lockfile scan, parse its JSON, compare two scans."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from autofix.contracts import SEVERITY_ORDER, Cve, Finding
from autofix.proc import ToolError, log, run

SCAN_TIMEOUT = 10 * 60  # seconds
SUPPORTED_ECOSYSTEMS = ("gradle",)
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
        """Identifies a vulnerability across scans, whatever the installed version."""
        return (self.package, self.cve)


def split_fixed_versions(value: str | None) -> tuple[str, ...]:
    """Trivy writes several fixed versions as one string: "11.0.15, 10.1.50"."""
    return tuple(v.strip() for v in (value or "").split(",") if v.strip())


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
    """Read a report file; an unreadable or malformed one raises ToolError."""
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


def _run_trivy(trivy: str, command: str, *args: str, cwd: str | Path, cache_dir: str | Path | None) -> None:
    """Run a Trivy command; a failure raises ToolError."""
    cache = ["--cache-dir", str(Path(cache_dir).resolve())] if cache_dir is not None else []
    result = run([trivy, command, *QUIET, *cache, *args], cwd=cwd, timeout=SCAN_TIMEOUT)
    if result.returncode != 0:
        raise ToolError(f"trivy failed ({result.returncode}): {result.output.strip()[-2000:]}")


def download_dbs(cache_dir: str | Path | None, *, trivy: str = "trivy") -> None:
    """Download the vulnerability DB and the Java DB. Only scan does this."""
    # `trivy image` is just the command that offers these flags; no image is scanned.
    for flag in ("--download-db-only", "--download-java-db-only"):
        _run_trivy(trivy, "image", flag, cwd=".", cache_dir=cache_dir)


def scan_fs(
    repo: str | Path,
    output: str | Path,
    *,
    trivy: str = "trivy",
    cache_dir: str | Path | None = None,
) -> list[Vulnerability]:
    """Scan the repo's lockfiles, save the JSON report to `output` and parse it.

    The DB is never updated here, so every scan in a run sees the same data as
    run-scan's `trivy-before.json`.
    """
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    _run_trivy(
        trivy, "fs",
        "--scanners", "vuln",
        "--format", "json", "--output", str(output),
        "--skip-dirs", "build", "--skip-dirs", ".gradle",
        "--skip-db-update", "--skip-java-db-update",
        ".",
        cwd=repo, cache_dir=cache_dir,
    )
    return load_report(output)


def new_vulnerabilities(before: list[Vulnerability], after: list[Vulnerability]) -> list[Vulnerability]:
    """HIGH and CRITICAL vulnerabilities in `after` that weren't in `before`.

    A package's version doesn't matter: a bump that leaves a CVE in place
    doesn't make it new.
    """
    seen = {v.key for v in before}
    new = []
    for v in after:
        if v.severity in NEW_VULNERABILITY_SEVERITIES and v.key not in seen:
            seen.add(v.key)
            new.append(v)
    return new


def remaining_cves(after: list[Vulnerability], package: str, cves: list[str]) -> list[str]:
    """The given CVEs that `after` still lists for `package`."""
    wanted = set(cves)
    return sorted({v.cve for v in after if v.package == package and v.cve in wanted})


def version_key(version: str) -> tuple:
    """Sort key that orders 9.0.113 < 10.1.50 < 11.0.15, and 2.0.202 < 2.0.1000."""
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in re.findall(r"\d+|[A-Za-z]+", version))


def group_findings(vulns: list[Vulnerability]) -> list[Finding]:
    """One finding per installed package version, highest severity first."""
    groups: dict[tuple[str, str, str], list[Vulnerability]] = {}
    for v in vulns:
        if v.ecosystem not in SUPPORTED_ECOSYSTEMS:
            log(f"trivy: skipping {v.package} ({v.cve}): unsupported type {v.ecosystem!r}")
            continue
        groups.setdefault((v.ecosystem, v.package, v.installed_version), []).append(v)

    findings = [_to_finding(group) for group in groups.values()]

    # A package installed in several versions needs the version in its id too.
    id_counts = Counter(f.id for f in findings)
    for f in findings:
        if id_counts[f.id] > 1:
            f.id += f"@{f.installed_version}"

    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.max_severity], f.id))


def _to_finding(group: list[Vulnerability]) -> Finding:
    """Combine all vulnerabilities of one installed package version.

    The finding is `no-fix` when any of its CVEs has no fixed version: it
    counts as fixed only once all its CVEs are gone, so it can't be.
    """
    severities: dict[str, str] = {}  # CVE -> the highest severity listed for it
    for v in group:
        severity = v.severity if v.severity in SEVERITY_ORDER else "UNKNOWN"
        severities[v.cve] = max(severity, severities.get(v.cve, "UNKNOWN"), key=SEVERITY_ORDER.get)
    cves = [Cve(id=cve, severity=severity) for cve, severity in severities.items()]
    cves.sort(key=lambda c: (-SEVERITY_ORDER[c.severity], c.id))

    # dict.fromkeys removes duplicates but keeps the order, unlike a set.
    fixed_versions = dict.fromkeys(version for v in group for version in v.fixed_versions)

    first = group[0]
    return Finding(
        id=f"{first.ecosystem}:{first.package}",
        ecosystem=first.ecosystem,
        package=first.package,
        installed_version=first.installed_version,
        fixed_versions=sorted(fixed_versions, key=version_key),
        cves=cves,
        max_severity=cves[0].severity,
        source_file=first.target,
        status="fixable" if all(v.fixed_versions for v in group) else "no-fix",
    )
