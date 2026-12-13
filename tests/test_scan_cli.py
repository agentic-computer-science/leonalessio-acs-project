"""scan.py end to end, with a fake ./gradlew and a fake trivy."""

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from autofix import contracts as c
from autofix.cli import scan

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
                   cwd=repo, check=True, capture_output=True)


def executable(path: Path, text: str) -> Path:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


class Service:
    def __init__(self, root: Path, tests_passed=7, tests_failed=0, trivy_exit=0, fixture="customer"):
        self.root, self.repo, self.out = root, root / "repo", root / "scan"
        self.repo.mkdir()
        cases = "".join(f'<testcase name="t{i}" classname="c.ATest"/>' for i in range(tests_passed))
        cases += "".join(f'<testcase name="f{i}" classname="c.ATest"><failure/></testcase>' for i in range(tests_failed))
        executable(self.repo / "gradlew", f"""#!{sys.executable}
import pathlib, sys
if "--version" in sys.argv:
    print("Gradle 9.9.3\\n\\nLauncher JVM:  21.0.13.1 (test)")
    sys.exit(0)
d = pathlib.Path("build/test-results/test"); d.mkdir(parents=True, exist_ok=True)
(d / "TEST-a.xml").write_text('<testsuite>{cases}</testsuite>')
print("BUILD")
sys.exit({1 if tests_failed else 0})
""")
        (self.repo / ".gitignore").write_text("build/\n")
        git(self.repo, "init", "-q")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "base")
        self.calls = root / "trivy-calls.txt"
        report = str(FIXTURES / f"{fixture}-trivy.json")
        self.trivy = executable(root / "fake-trivy", f"""#!{sys.executable}
import shutil, sys
args = sys.argv[1:]
open({str(self.calls)!r}, "a").write(" ".join(args) + "\\n")
if args == ["--version"]:
    print("Version: 0.76.2"); sys.exit(0)
if "--output" in args:
    shutil.copyfile({report!r}, args[args.index("--output") + 1])
sys.exit({trivy_exit})
""")
        self.github_output = root / "github-output"
        self.github_output.write_text("other=1\n")

    def run(self):
        return scan.main(["--repo", str(self.repo), "--out", str(self.out), "--service", "customer-service",
                          "--trivy", str(self.trivy), "--github-output", str(self.github_output)])


def test_scan_writes_all_files(tmp_path):
    svc = Service(tmp_path)
    assert svc.run() == 0
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=svc.repo, capture_output=True, text=True).stdout.strip()

    baseline = c.load(c.Baseline, svc.out / "baseline.json")
    assert baseline == c.Baseline(base, True, c.TestCounts(7, 0, 0), "9.9.3", "21.0.13.1")

    findings = c.load(c.Findings, svc.out / "findings.json")
    assert (findings.repo, findings.base_commit, findings.trivy_version) == ("customer-service", base, "0.76.2")
    assert {f.package: f.status for f in findings.findings} == {"com.h2database:h2": "fixable", "log4j:log4j": "no-fix"}
    assert json.loads((svc.out / "trivy-before.json").read_text())["Trivy"]["Version"] == "0.76.2"
    assert svc.github_output.read_text() == f"other=1\nfindings_count=1\nbase_commit={base}\n"


def test_only_scan_updates_the_db(tmp_path):
    svc = Service(tmp_path)
    svc.run()
    calls = svc.calls.read_text().splitlines()
    assert any("--download-db-only" in line for line in calls)
    assert any("--download-java-db-only" in line for line in calls)
    (fs,) = [line for line in calls if line.startswith("fs ")]
    assert "--skip-db-update" in fs and "--skip-java-db-update" in fs


def test_failing_baseline_stops_the_run(tmp_path):
    svc = Service(tmp_path, tests_failed=1)
    assert svc.run() == 1
    baseline = c.load(c.Baseline, svc.out / "baseline.json")
    assert not baseline.build_ok and baseline.tests.failed == 1
    assert not (svc.out / "findings.json").exists()
    assert not svc.calls.exists()  # Trivy never ran
    assert "findings_count" not in svc.github_output.read_text()


def test_dirty_checkout_is_a_tool_error(tmp_path):
    svc = Service(tmp_path)
    (svc.repo / "stray.txt").write_text("x")
    assert svc.run() == 2
    assert not (svc.out / "baseline.json").exists()


def test_trivy_failure_is_a_tool_error(tmp_path):
    svc = Service(tmp_path, trivy_exit=1)
    assert svc.run() == 2
    assert not (svc.out / "findings.json").exists()
