"""Grouping Trivy results into findings, on the phase 1 fixtures."""

from pathlib import Path

import pytest

from autofix import trivy
from autofix.gradle import parse_versions
from autofix.proc import ToolError

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def findings(service):
    return {f.package: f for f in trivy.group_findings(trivy.load_report(FIXTURES / f"{service}-trivy.json"))}


def test_payment_findings():
    f = findings("payment")
    cc = f["commons-collections:commons-collections"]
    assert cc.id == "gradle:commons-collections:commons-collections"
    assert (cc.ecosystem, cc.installed_version, cc.source_file, cc.status) == ("gradle", "3.2.1", "gradle.lockfile", "fixable")
    assert [(c.id, c.severity) for c in cc.cves] == [("CVE-2015-7501", "CRITICAL"), ("CVE-2015-6420", "HIGH")]
    assert cc.max_severity == "CRITICAL" and cc.fixed_versions == ["3.2.2"]
    assert f["org.yaml:snakeyaml"].fixed_versions == ["2.0"]


def test_any_cve_without_a_fix_makes_the_package_no_fix():
    f = findings("customer")
    log4j = f["log4j:log4j"]
    assert log4j.status == "no-fix"
    assert log4j.fixed_versions == ["2.0"]  # Log4j 2, a different artifact
    assert f["com.h2database:h2"].status == "fixable"


def test_level_two_pin_groups_per_package_and_sorts_versions():
    f = findings("communication")
    assert len(f) == 12 and all(x.status == "fixable" for x in f.values())
    tomcat = f["org.apache.tomcat.embed:tomcat-embed-core"]
    assert len(tomcat.cves) == 19
    assert tomcat.fixed_versions[0] == "9.0.113" and tomcat.fixed_versions[-1] == "11.0.25"
    assert len(set(tomcat.fixed_versions)) == len(tomcat.fixed_versions)


def test_findings_are_ordered_by_severity():
    order = [f.max_severity for f in trivy.group_findings(trivy.load_report(FIXTURES / "communication-trivy.json"))]
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    assert order == sorted(order, key=lambda s: -rank[s])


def V(cve, severity, fixed=("2.0",), version="1.0", ecosystem="gradle"):
    return trivy.Vulnerability("g:a", version, cve, severity, tuple(fixed), "gradle.lockfile", ecosystem)


def test_duplicate_cve_keeps_highest_severity():
    (f,) = trivy.group_findings([V("CVE-1", "MEDIUM"), V("CVE-1", "HIGH"), V("CVE-1", "LOW")])
    assert [(c.id, c.severity) for c in f.cves] == [("CVE-1", "HIGH")]


def test_two_installed_versions_get_separate_ids():
    ids = sorted(f.id for f in trivy.group_findings([V("CVE-1", "HIGH", version="1.0"), V("CVE-1", "HIGH", version="1.1")]))
    assert ids == ["gradle:g:a@1.0", "gradle:g:a@1.1"]


@pytest.mark.parametrize("ecosystem", ["jar", "npm"])
def test_unsupported_ecosystems_are_skipped(ecosystem):
    assert trivy.group_findings([V("CVE-1", "HIGH", ecosystem=ecosystem)]) == []


def test_unknown_severity_is_unknown():
    (f,) = trivy.group_findings([V("CVE-1", "NEGLIGIBLE")])
    assert f.max_severity == "UNKNOWN"


def test_version_key():
    versions = ["11.0.3", "9.0.118", "10.1.5", "2.0.1000", "2.0.202", "1.0.0-rc1", "1.0.0"]
    assert sorted(versions, key=trivy.version_key) == [
        "1.0.0", "1.0.0-rc1", "2.0.202", "2.0.1000", "9.0.118", "10.1.5", "11.0.3"]


def test_parse_gradle_versions():
    gradle9 = "Gradle 9.9.3\n\nLauncher JVM:  21.0.13.1 (Ubuntu)\nDaemon JVM:    /usr/lib/jvm/x\n"
    gradle8 = "Gradle 8.14.3\n\nJVM:          21.0.9 (Eclipse Adoptium 21.0.9+10)\n"
    assert parse_versions(gradle9) == ("9.9.3", "21.0.13.1")
    assert parse_versions(gradle8) == ("8.14.3", "21.0.9")
    with pytest.raises(ToolError):
        parse_versions("Welcome to Gradle")
