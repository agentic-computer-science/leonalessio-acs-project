"""verify.py end to end, with a fake ./gradlew and a fake trivy.

The real-tool version of these scenarios runs on a communication-service
clone; see "Phase 2" in docs/PLAN.md.
"""

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from autofix import contracts as c
from autofix.cli import verify

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TEXT = "gradle:org.apache.commons:commons-text"
BOOT = "gradle:org.springframework.boot:spring-boot"


def git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
                   cwd=repo, check=True, capture_output=True)


def junit(passed, failed=0):
    cases = [f'<testcase name="t{i}" classname="com.example.MessageTest"/>' for i in range(passed)]
    cases += [f'<testcase name="bad{i}" classname="com.example.MessageTest"><failure/></testcase>'
              for i in range(failed)]
    return f'<testsuite name="com.example.MessageTest">{"".join(cases)}</testsuite>'


class Service:
    """A tiny service repo plus run-scan's files, with switchable tool behaviour."""

    def __init__(self, root: Path):
        self.root = root
        self.repo = root / "repo"
        self.scan = root / "scan"
        self.out = root / "out"
        self.gradle_conf = root / "gradle.json"
        self.after_report = root / "after.json"
        self.repo.mkdir()
        self.scan.mkdir()

        gradlew = self.repo / "gradlew"
        gradlew.write_text(f"""#!{sys.executable}
import json, pathlib, sys
conf = json.loads(pathlib.Path({str(self.gradle_conf)!r}).read_text())
pathlib.Path({str(root / 'gradle-ran')!r}).write_text("yes")
if conf["xml"] is not None:
    d = pathlib.Path("build/test-results/test"); d.mkdir(parents=True, exist_ok=True)
    (d / "TEST-x.xml").write_text(conf["xml"])
print("BUILD " + ("SUCCESSFUL" if conf["exit"] == 0 else "FAILED"))
sys.exit(conf["exit"])
""")
        gradlew.chmod(gradlew.stat().st_mode | stat.S_IEXEC)
        (self.repo / "gradle").mkdir()
        (self.repo / "gradle/libs.versions.toml").write_text('commons-text = "1.9"\n')
        (self.repo / "gradle.lockfile").write_text("org.apache.commons:commons-text:1.9=runtimeClasspath\n")
        (self.repo / "build.gradle.kts").write_text("plugins { java }\n")
        (self.repo / "src/test/java").mkdir(parents=True)
        (self.repo / "src/test/java/MessageTest.java").write_text("class MessageTest {}\n")
        (self.repo / ".gitignore").write_text("build/\n")
        git(self.repo, "init", "-q")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "base")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                   capture_output=True, text=True, check=True).stdout.strip()

        self.trivy = root / "fake-trivy"
        self.trivy.write_text(f"""#!{sys.executable}
import shutil, sys
out = sys.argv[sys.argv.index("--output") + 1]
shutil.copyfile({str(self.after_report)!r}, out)
""")
        self.trivy.chmod(self.trivy.stat().st_mode | stat.S_IEXEC)

        before = json.loads((FIXTURES / "communication-trivy.json").read_text())
        (self.scan / "trivy-before.json").write_text(json.dumps(before))
        c.save(c.Baseline(base_commit=self.base, build_ok=True, tests=c.TestCounts(7, 0, 0),
                          gradle_version="9.9.3", java_version="21"), self.scan / "baseline.json")
        cve = lambda i, s: c.Cve(id=i, severity=s)
        c.save(c.Findings(schema=1, repo="communication-service", base_commit=self.base,
                          trivy_version="0.76.2", findings=[
            c.Finding(id=TEXT, ecosystem="gradle", package="org.apache.commons:commons-text",
                      installed_version="1.9", fixed_versions=["1.10.0"],
                      cves=[cve("CVE-2022-42889", "CRITICAL")], max_severity="CRITICAL",
                      source_file="gradle.lockfile", status="fixable"),
            c.Finding(id=BOOT, ecosystem="gradle", package="org.springframework.boot:spring-boot",
                      installed_version="4.0.0", fixed_versions=["4.0.6"],
                      cves=[cve("CVE-2026-40976", "CRITICAL"), cve("CVE-2026-40973", "HIGH")],
                      max_severity="CRITICAL", source_file="gradle.lockfile", status="fixable"),
        ]), self.scan / "findings.json")

        self.set_build(passed=7)
        self.set_after(drop_packages=[])

    def set_build(self, passed, failed=0, exit_code=None, xml=True):
        exit_code = (1 if failed else 0) if exit_code is None else exit_code
        self.gradle_conf.write_text(json.dumps(
            {"xml": junit(passed, failed) if xml else None, "exit": exit_code}))

    def set_after(self, drop_packages, add=()):
        """The re-scan: trivy-before minus `drop_packages`, plus `add` vulnerabilities."""
        report = json.loads((self.scan / "trivy-before.json").read_text())
        for result in report["Results"]:
            result["Vulnerabilities"] = [v for v in result.get("Vulnerabilities") or []
                                         if v["PkgName"] not in drop_packages] + list(add)
        self.after_report.write_text(json.dumps(report))

    def run(self, *mode):
        code = verify.main(["--repo", str(self.repo), "--base", self.base, "--scan-dir", str(self.scan),
                            *mode, "--out", str(self.out), "--trivy", str(self.trivy)])
        path = self.out / "verify.json"
        return code, (c.load(c.VerifyResult, path) if path.exists() else None)

    def gradle_ran(self):
        return (self.root / "gradle-ran").exists()


@pytest.fixture
def svc(tmp_path):
    return Service(tmp_path)


def states(result):
    return [(ch.name, ch.passed) for ch in result.checks]


def test_fixed_finding_passes(svc):
    (svc.repo / "gradle/libs.versions.toml").write_text('commons-text = "1.10.0"\n')
    svc.set_after(drop_packages=["org.apache.commons:commons-text"])
    code, r = svc.run("--finding", TEXT)
    assert code == 0 and r.passed and r.failed_check is None
    assert states(r) == [("diff_scope", True), ("build_and_tests", True), ("rescan", True)]
    assert r.findings == [c.FindingStatus(TEXT, "fixed", [])]
    assert (svc.out / "trivy-after.json").exists()


def test_untouched_tree_is_still_vulnerable(svc):
    code, r = svc.run("--finding", TEXT)
    assert code == 1 and r.failed_check == "rescan"
    assert r.findings == [c.FindingStatus(TEXT, "still-vulnerable", ["CVE-2022-42889"])]
    assert "still vulnerable: CVE-2022-42889" in r.checks[2].reason


def test_changed_test_fails_diff_scope_and_stops(svc):
    (svc.repo / "src/test/java/MessageTest.java").unlink()
    code, r = svc.run("--finding", TEXT)
    assert code == 1 and r.failed_check == "diff_scope"
    assert states(r) == [("diff_scope", False), ("build_and_tests", None), ("rescan", None)]
    assert r.checks[0].files == ["src/test/java/MessageTest.java"]
    assert not svc.gradle_ran() and r.findings == []


def test_build_script_change_is_flagged(svc):
    (svc.repo / "build.gradle.kts").write_text("plugins { java }\n// edited\n")
    svc.set_after(drop_packages=["org.apache.commons:commons-text"])
    code, r = svc.run("--finding", TEXT)
    assert code == 0 and r.checks[0].flags == ["build-script-changed"]


def test_fewer_tests_than_baseline_fails(svc):
    svc.set_build(passed=0, xml=False)  # a disabled test task writes no results
    code, r = svc.run("--finding", TEXT)
    assert code == 1 and r.failed_check == "build_and_tests"
    assert r.checks[1].tests == c.TestCounts(0, 0, 0)
    assert r.checks[1].reason == "0 tests ran, the baseline ran 7"
    assert r.checks[2].passed is None


def test_failing_test_fails_even_with_ignore_failures(svc):
    svc.set_build(passed=7, failed=1, exit_code=0)
    code, r = svc.run("--finding", TEXT)
    assert code == 1 and r.failed_check == "build_and_tests"
    assert r.checks[1].failing_tests == ["MessageTest.bad0"]
    assert "BUILD SUCCESSFUL" in r.checks[1].log_tail


def test_new_vulnerability_fails_the_rescan(svc):
    added = {"VulnerabilityID": "CVE-2015-7501", "PkgName": "commons-collections:commons-collections",
             "InstalledVersion": "3.2.1", "FixedVersion": "3.2.2", "Severity": "CRITICAL"}
    svc.set_after(drop_packages=["org.apache.commons:commons-text"], add=[added])
    code, r = svc.run("--finding", TEXT)
    assert code == 1 and r.failed_check == "rescan"
    assert r.new_vulnerabilities == [c.NewVulnerability(
        "CVE-2015-7501", "commons-collections:commons-collections", "3.2.1", "CRITICAL")]
    assert r.findings[0].status == "fixed"


def test_all_runs_every_check_and_reports_every_finding(svc):
    (svc.repo / "src/test/java/MessageTest.java").write_text("// edited\n")
    svc.set_after(drop_packages=["org.apache.commons:commons-text"])
    code, r = svc.run("--all")
    assert code == 1 and r.mode == "all" and r.finding_id is None
    assert states(r) == [("diff_scope", False), ("build_and_tests", True), ("rescan", True)]
    assert {f.id: f.status for f in r.findings} == {TEXT: "fixed", BOOT: "still-vulnerable"}


def test_all_passes_with_findings_left(svc):
    svc.set_after(drop_packages=["org.apache.commons:commons-text"])
    code, r = svc.run("--all")
    assert code == 0 and r.passed


@pytest.mark.parametrize("breakage", ["unknown-finding", "missing-baseline", "bad-base"])
def test_bad_input_is_a_tool_error(svc, breakage):
    mode = ["--finding", TEXT]
    if breakage == "unknown-finding":
        mode = ["--finding", "gradle:nope"]
    elif breakage == "missing-baseline":
        (svc.scan / "baseline.json").unlink()
    else:
        svc.base = "0" * 40
    code, r = svc.run(*mode)
    assert code == 2 and r is None
