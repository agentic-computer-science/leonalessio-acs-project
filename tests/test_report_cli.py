"""report.py: the pull request's description, from the other jobs' files."""

import pytest

from autofix import contracts as c
from autofix.cli import report

TEXT, BOOT, YAML, LOG4J, H2 = "g:text", "g:boot", "g:yaml", "g:log4j", "g:h2"


def finding(id_, cves=("CVE-1",)):
    return c.Finding(id=id_, ecosystem="gradle", package=f"pkg:{id_[2:]}", installed_version="1.0",
                     fixed_versions=["2.0"], cves=[c.Cve(x, "HIGH") for x in cves], max_severity="HIGH",
                     source_file="gradle.lockfile", status="fixable")


def result(id_, status, *, cost=0.0, version=None, commit=None, reason=None):
    sessions = [c.Session("s", 1, 5, cost, 90.0, "success", True)] if cost else []
    return c.FindingResult(id=id_, status=status, attempts=len(sessions), sessions=sessions, last_failed_check=None,
                           fixed_version=version, commit=commit, reason=reason)


class Files:
    """The three jobs' folders. Change a part, then `write`."""

    def __init__(self, root):
        self.root = root
        self.findings = [finding(TEXT, ["CVE-1", "CVE-2"]), finding(BOOT), finding(YAML), finding(LOG4J), finding(H2)]
        self.fix = c.FixResult("claude-code", "claude-opus-5-5", "api-key", [
            result(TEXT, "fixed", cost=0.5, version="1.10.0", commit="abcdef1234567"),
            result(BOOT, "fixed-by-earlier"),
            result(YAML, "reverted", cost=1.25, reason="out of attempts (3);\nlast failed check: rescan"),
            result(LOG4J, "fixed", version="2.0", commit="1234567890"),
        ])
        self.verify = c.VerifyResult(
            mode="all", finding_id=None, passed=True, failed_check=None, new_vulnerabilities=[],
            checks=[c.Check("diff_scope", True, flags=["build-script-changed"]),
                    c.Check("build_and_tests", True, tests=c.TestCounts(8, 0, 1)), c.Check("rescan", True)],
            findings=[c.FindingStatus(TEXT, "fixed", []), c.FindingStatus(BOOT, "fixed", []),
                      c.FindingStatus(YAML, "still-vulnerable", ["CVE-1"]),
                      c.FindingStatus(LOG4J, "still-vulnerable", ["CVE-1"]),
                      c.FindingStatus(H2, "still-vulnerable", ["CVE-1"])])

    def run(self):
        c.save(c.Findings(1, "svc", "sha", "0.76.2", self.findings), self.root / "scan/findings.json")
        c.save(c.Baseline("sha", True, c.TestCounts(7, 0, 0), "9", "21"), self.root / "scan/baseline.json")
        c.save(self.fix, self.root / "fix/result.json")
        c.save(self.verify, self.root / "verify/verify.json")
        out = self.root / "pr/report.md"
        code = report.main(["--scan-dir", str(self.root / "scan"), "--fix-dir", str(self.root / "fix"),
                            "--verify-dir", str(self.root / "verify"), "--out", str(out)])
        return code, out.read_text() if out.exists() else None


@pytest.fixture
def files(tmp_path):
    return Files(tmp_path)


def section(text, title):
    return text.split(f"## {title}\n\n")[1].split("\n\n## ")[0].strip()


def test_fixed_and_open_findings_follow_verify_json(files):
    code, text = files.run()
    assert code == 0
    assert section(text, "Fixed").splitlines()[2:] == [
        "| `pkg:text` | 1.0 | 1.10.0 | CVE-1, CVE-2 | abcdef1 |",
        "| `pkg:boot` | 1.0 | fixed by another update | CVE-1 |  |",
    ]
    assert section(text, "Needs human review").splitlines() == [
        "- `pkg:yaml` 1.0 (HIGH): out of attempts (3); last failed check: rescan",
        # result.json says fixed, verify.json says it isn't: verify.json wins.
        "- `pkg:log4j` 1.0 (HIGH): fixed during the run, but vulnerable again in the final check",
        "- `pkg:h2` 1.0 (HIGH): not attempted",
    ]


def test_checks_and_run(files):
    _, text = files.run()
    checks = section(text, "Checks")
    assert "Tests before: 7 run, 0 failed, 0 skipped" in checks
    assert "Tests after: 8 run, 0 failed, 1 skipped" in checks
    assert "`build.gradle.kts` was changed" in checks
    assert section(text, "Run").splitlines() == [
        "- Agent: claude-code, model `claude-opus-5-5`", "- Attempts: 2", "- Cost: $1.75", "- Agent time: 3 min"]


def test_nothing_left_and_build_script_untouched(files):
    files.findings = files.findings[:1]
    files.verify.checks[0].flags = []
    _, text = files.run()
    assert section(text, "Needs human review") == "Nothing."
    assert "build.gradle.kts" not in text


@pytest.mark.parametrize("harness,auth,cost", [
    ("claude-code", "subscription", "$1.75 (estimate: a subscription was used)"),
    ("opencode", "none", "not reported by Ollama"),
])
def test_cost_says_what_it_means(files, harness, auth, cost):
    files.fix.harness, files.fix.auth = harness, auth
    assert f"- Cost: {cost}\n" in files.run()[1]


@pytest.mark.parametrize("change", [{"passed": False, "failed_check": "rescan"}, {"mode": "finding", "finding_id": TEXT}])
def test_no_report_unless_verify_all_passed(files, change):
    for name, value in change.items():
        setattr(files.verify, name, value)
    assert files.run() == (2, None)


def test_missing_file_is_a_tool_error(tmp_path):
    assert report.main(["--scan-dir", str(tmp_path), "--fix-dir", str(tmp_path), "--verify-dir", str(tmp_path),
                        "--out", str(tmp_path / "r.md")]) == 2
