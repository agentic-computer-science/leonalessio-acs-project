"""Trivy: run a lockfile scan, parse its JSON, compare two scans."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from autofix.proc import ToolError, run

SCAN_TIMEOUT = 10 * 60
NEW_VULNERABILITY_SEVERITIES = ("HIGH", "CRITICAL")


@dataclass(frozen=True)
class Vulnerability:
    package: str  # e.g. "org.apache.commons:commons-text"
    installed_version: str
    cve: str
    severity: str
    fixed_versions: tuple[str, ...]  # empty when Trivy lists no fix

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
    args = [trivy, "fs", "--quiet", "--scanners", "vuln", "--format", "json", "--output", str(output),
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
