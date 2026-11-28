"""The Trivy fixtures from phase 1 contain each mock service's planted CVEs.

The fixtures are real `trivy fs --scanners vuln --format json .` output (Trivy
0.76.2) from each service's committed gradle.lockfile. Later phases parse them.
"""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# service -> {(package, installed version): CVEs that must be listed}
PLANTED = {
    "communication": {
        ("org.apache.commons:commons-text", "1.9"): {"CVE-2022-42889"},
        # Level 2: Spring Boot 4.0.0 and the versions its BOM manages.
        ("org.springframework.boot:spring-boot", "4.0.0"): set(),
        ("org.apache.tomcat.embed:tomcat-embed-core", "11.0.14"): set(),
    },
    "payment": {
        ("commons-collections:commons-collections", "3.2.1"): {"CVE-2015-7501"},
        ("org.yaml:snakeyaml", "1.33"): {"CVE-2022-1471"},
    },
    "customer": {
        ("log4j:log4j", "1.2.17"): {"CVE-2019-17571"},
        ("com.h2database:h2", "1.4.200"): {"CVE-2021-42392"},
    },
}

# Services pinned to a current Spring Boot have nothing but their plants.
ONLY_PLANTED = {"payment", "customer"}


def _vulnerabilities(service):
    data = json.loads((FIXTURES / f"{service}-trivy.json").read_text())
    assert data["Trivy"]["Version"] == "0.76.2"
    found = {}
    for result in data["Results"]:
        assert result["Target"] == "gradle.lockfile"
        for v in result.get("Vulnerabilities") or []:
            found.setdefault((v["PkgName"], v["InstalledVersion"]), set()).add(v["VulnerabilityID"])
    return found


@pytest.mark.parametrize("service", sorted(PLANTED))
def test_planted_cves_are_listed(service):
    found = _vulnerabilities(service)
    for package, cves in PLANTED[service].items():
        assert package in found, f"{service}: {package} not in the scan"
        assert cves <= found[package]
    if service in ONLY_PLANTED:
        assert set(found) == set(PLANTED[service])


def test_level_two_pin_reaches_many_managed_packages():
    found = _vulnerabilities("communication")
    assert len(found) >= 10
