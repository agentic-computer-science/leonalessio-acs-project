"""orchestrator.py end to end, with a fake claude/opencode, ./gradlew and trivy.

The fake agent plays a script: each call takes the next step, writes its
files into the checkout, sets what the fake build and re-scan will report,
and prints a `claude -p --output-format json` result, or `opencode run
--format json` events when called as opencode. The real run with
Opus 5.5 on a communication-service clone is in docs/PLAN.md, phase 4.
"""

import json
import stat
import subprocess
import sys

import pytest

from autofix import agent, claude_code
from autofix import opencode as oc
from autofix import contracts as c
from autofix.cli import orchestrator
from test_verify_cli import BOOT, TEXT, Service

TEXT_PKG = "org.apache.commons:commons-text"
BOOT_PKG = "org.springframework.boot:spring-boot"


class Run(Service):
    def __init__(self, root):
        super().__init__(root)
        self.fix = root / "fix"
        self.script = root / "claude-script.json"
        self.calls = root / "claude-calls.jsonl"
        self.claude = root / "fake-claude"
        self.claude.write_text(f"""#!{sys.executable}
import json, pathlib, sys, os
script = pathlib.Path({str(self.script)!r})
steps = json.loads(script.read_text())
step = steps.pop(0)
script.write_text(json.dumps(steps))
with open({str(self.calls)!r}, "a") as log:
    log.write(json.dumps({{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "env": sorted(os.environ),
                          "cwd": os.getcwd(), "config": os.environ.get("OPENCODE_CONFIG_CONTENT")}}) + "\\n")
for path, text in step.get("files", {{}}).items():
    p = pathlib.Path(path); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
if "gradle" in step:
    pathlib.Path({str(self.gradle_conf)!r}).write_text(json.dumps(step["gradle"]))
if "after" in step:
    pathlib.Path({str(self.after_report)!r}).write_text(json.dumps(step["after"]))
if sys.argv[1] == "run":  # played as opencode: JSON events, one per line
    sid = "ses_oc1"
    if step.get("exit"):
        print(json.dumps({{"type": "error", "sessionID": sid,
                          "error": {{"name": "APIError", "data": {{"message": step.get("stderr", "boom")}}}}}}))
        sys.exit(step["exit"])
    for _ in range(step.get("turns", 3)):
        print(json.dumps({{"type": "step_start", "sessionID": sid, "part": {{"type": "step-start"}}}}))
        print(json.dumps({{"type": "step_finish", "sessionID": sid,
                          "part": {{"type": "step-finish", "reason": "tool-calls", "cost": 0}}}}))
    print(json.dumps({{"type": "text", "sessionID": sid, "part": {{"type": "text", "text": "done"}}}}))
    sys.exit(0)
if step.get("exit"):
    print(step.get("stderr", "boom"), file=sys.stderr); sys.exit(step["exit"])
print(json.dumps({{"type": "result", "subtype": step.get("subtype", "success"),
                  "is_error": step.get("subtype", "success") != "success",
                  "num_turns": step.get("turns", 5), "session_id": "sess-1",
                  "total_cost_usd": step.get("cost", 0.5), "result": "done", "errors": step.get("errors", [])}}))
""")
        self.claude.chmod(self.claude.stat().st_mode | stat.S_IEXEC)

    def report_without(self, *packages):
        report = json.loads((self.scan / "trivy-before.json").read_text())
        for result in report["Results"]:
            result["Vulnerabilities"] = [v for v in result.get("Vulnerabilities") or []
                                         if v["PkgName"] not in packages]
        return report

    def bump_text(self, **extra):
        """A correct commons-text fix: catalog plus lockfile, build passes, CVE gone."""
        return {"files": {"gradle/libs.versions.toml": 'commons-text = "1.10.0"\n',
                          "gradle.lockfile": f"{TEXT_PKG}:1.10.0=runtimeClasspath\n"},
                "gradle": {"xml": _junit(7), "exit": 0},
                "after": self.report_without(TEXT_PKG), **extra}

    def play(self, *steps, extra=()):
        self.script.write_text(json.dumps(list(steps)))
        code = orchestrator.main([
            "--repo", str(self.repo), "--scan-dir", str(self.scan), "--out", str(self.fix),
            "--claude", str(self.claude), "--trivy", str(self.trivy), *extra])
        path = self.fix / "result.json"
        return code, (c.load(c.FixResult, path) if path.exists() else None)

    def calls_made(self):
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, capture_output=True, text=True,
                              check=True).stdout

    def clean(self):
        return self.git("status", "--porcelain", "--untracked-files=all") == ""


def _junit(passed, failed=0):
    from test_verify_cli import junit
    return junit(passed, failed)


@pytest.fixture(autouse=True)
def api_key(monkeypatch):
    """Every test starts with an API key and no subscription token."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)


@pytest.fixture
def run(tmp_path):
    return Run(tmp_path)


def by_id(result):
    return {f.id: f for f in result.findings}


def test_fix_on_first_attempt_commits_and_writes_a_patch(run):
    code, result = run.play(run.bump_text(), extra=["--only", TEXT])
    assert code == 0
    (text,) = result.findings
    assert (text.status, text.attempts, text.fixed_version) == ("fixed", 1, "1.10.0")
    assert text.sessions[0].verified is True and text.sessions[0].stop_reason == "success"
    assert run.git("log", "-1", "--format=%s").strip() == \
        "fix(deps): bump org.apache.commons:commons-text 1.9 -> 1.10.0 (CVE-2022-42889)"
    assert text.commit == run.git("rev-parse", "HEAD").strip()
    (patch,) = (run.fix / "patches").iterdir()
    assert patch.name.startswith("0001-fix-deps-bump-org.apache.commons-commons-text")
    assert "+org.apache.commons:commons-text:1.10.0=runtimeClasspath" in patch.read_text()
    assert run.clean()
    assert (run.fix / "attempts/01-gradle-org.apache.commons-commons-text/attempt-1/verify.json").exists()


def test_session_command_and_environment(run, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs-secret")
    monkeypatch.setenv("AUTOFIX_PAT", "pat-secret")
    run.play(run.bump_text(), extra=["--only", TEXT, "--model", "claude-sonnet-5-5", "--max-turns", "7"])
    (call,) = run.calls_made()
    argv = call["argv"]
    assert argv[:2] == ["-p", "--bare"]
    assert argv[argv.index("--model") + 1] == "claude-sonnet-5-5"
    assert argv[argv.index("--max-turns") + 1] == "7"
    assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
    assert "--tools=Read,Glob,Grep,Edit,Write,Bash" in argv
    assert "Bash(./gradlew:*)" in argv and "--resume" not in argv
    assert "ANTHROPIC_API_KEY" in call["env"]
    assert "GITHUB_TOKEN" not in call["env"] and "AUTOFIX_PAT" not in call["env"]
    assert call["cwd"] == str(run.repo)
    # The fix prompt names the finding and goes in on stdin.
    assert "`org.apache.commons:commons-text`" in call["stdin"]
    assert "CVE-2022-42889 (CRITICAL)" in call["stdin"]
    assert "--dependency commons-text" in call["stdin"]


def test_failed_check_resumes_with_the_repair_prompt(run):
    failing = {"files": {"gradle/libs.versions.toml": 'commons-text = "1.10.0"\n'},
               "gradle": {"xml": _junit(6, 1), "exit": 1}}
    code, result = run.play(failing, run.bump_text(), extra=["--only", TEXT])
    assert code == 0
    (text,) = result.findings
    assert (text.status, text.attempts) == ("fixed", 2)
    assert [s.verified for s in text.sessions] == [False, True]
    first, second = run.calls_made()
    assert "--resume" not in first["argv"]
    assert second["argv"][second["argv"].index("--resume") + 1] == "sess-1"
    assert "Failed check: build_and_tests" in second["stdin"]
    assert "attempt 2 of 3" in second["stdin"]
    assert "`com.example.MessageTest.bad0`" in second["stdin"] or "MessageTest.bad0" in second["stdin"]
    assert "BUILD FAILED" in second["stdin"]  # the log tail


def test_out_of_attempts_reverts_to_a_clean_tree(run):
    bad = {"files": {"gradle/libs.versions.toml": 'commons-text = "1.10.0"\n',
                     "src/test/java/MessageTest.java": "// deleted\n",
                     "notes.txt": "untracked\n"}}
    code, result = run.play(bad, extra=["--only", TEXT, "--max-attempts", "1"])
    assert code == 0
    (text,) = result.findings
    assert (text.status, text.attempts, text.last_failed_check) == ("reverted", 1, "diff_scope")
    assert text.reason == "out of attempts (1); last failed check: diff_scope"
    assert run.clean() and run.git("rev-parse", "HEAD").strip() == run.base
    assert list((run.fix / "patches").iterdir()) == []


def test_fixed_by_earlier_and_no_fix(run):
    findings = c.load(c.Findings, run.scan / "findings.json")
    findings.findings[1].max_severity = "HIGH"  # Boot after commons-text
    findings.findings.append(c.Finding(
        id="gradle:log4j:log4j", ecosystem="gradle", package="log4j:log4j", installed_version="1.2.17",
        fixed_versions=[], cves=[c.Cve("CVE-2019-17571", "CRITICAL")], max_severity="CRITICAL",
        source_file="gradle.lockfile", status="no-fix"))
    c.save(findings, run.scan / "findings.json")
    # The commons-text fix also removes the Boot CVEs, so Boot needs no session.
    code, result = run.play(run.bump_text(after=run.report_without(TEXT_PKG, BOOT_PKG)))
    assert code == 0
    r = by_id(result)
    assert [f.id for f in result.findings] == [TEXT, "gradle:log4j:log4j", BOOT]
    assert r[TEXT].status == "fixed"
    assert (r[BOOT].status, r[BOOT].attempts, r[BOOT].sessions) == ("fixed-by-earlier", 0, [])
    assert (r["gradle:log4j:log4j"].status, r["gradle:log4j:log4j"].attempts) == ("no-fix", 0)
    assert len(run.calls_made()) == 1


def test_a_tool_error_is_retried_once_then_recorded(run):
    code, result = run.play({"exit": 1, "stderr": "network down"}, run.bump_text(), extra=["--only", TEXT])
    assert code == 0 and by_id(result)[TEXT].status == "fixed"
    assert by_id(result)[TEXT].attempts == 1  # the tool error isn't an attempt

    (run.root / "second").mkdir()
    run2 = Run(run.root / "second")
    code, result = run2.play({"exit": 1}, {"exit": 1}, extra=["--only", TEXT])
    (text,) = result.findings
    assert code == 0 and (text.status, text.attempts) == ("error", 0)
    assert "claude exited with 1" in text.reason
    assert run2.clean()


def test_auth_failure_is_a_tool_error_not_an_attempt(run):
    no_turns = {"subtype": "error_during_execution", "turns": 0, "errors": ["Invalid API key"]}
    code, result = run.play(no_turns, no_turns, extra=["--only", TEXT])
    (text,) = result.findings
    assert (text.status, text.attempts) == ("error", 0)
    assert "Invalid API key" in text.reason


def test_budget_stops_new_sessions(run):
    expensive = {"files": {"gradle/libs.versions.toml": 'commons-text = "1.10.0"\n'},
                 "gradle": {"xml": _junit(6, 1), "exit": 1}, "cost": 3.0}
    code, result = run.play(expensive, extra=["--budget-usd", "2"])
    r = by_id(result)
    assert (r[TEXT].status, r[TEXT].attempts) == ("reverted", 1)
    assert "run budget" in r[TEXT].reason
    assert (r[BOOT].status, r[BOOT].attempts) == ("skipped", 0)
    assert len(run.calls_made()) == 1 and run.clean()
    # The session got the remaining budget as its own cap.
    argv = run.calls_made()[0]["argv"]
    assert argv[argv.index("--max-budget-usd") + 1] == "2.00"


@pytest.mark.parametrize("problem", ["dirty", "not-at-base", "out-inside-repo", "unknown-only"])
def test_bad_start_is_a_tool_error(run, problem):
    extra = []
    if problem == "dirty":
        (run.repo / "build.gradle.kts").write_text("// edited\n")
    elif problem == "not-at-base":
        (run.repo / "README.md").write_text("x\n")
        run.git("add", ".")
        subprocess.run(["git", "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "x"],
                       cwd=run.repo, check=True)
    elif problem == "out-inside-repo":
        run.fix = run.repo / "fix"
    else:
        extra = ["--only", "gradle:nope"]
    code, result = run.play(extra=extra)
    assert code == 2 and result is None and run.calls_made() == []


def test_commit_message_lists_every_locked_version():
    f = c.Finding(id=TEXT, ecosystem="gradle", package=TEXT_PKG, installed_version="1.9",
                  fixed_versions=["1.10.0"], cves=[c.Cve("CVE-1", "HIGH"), c.Cve("CVE-2", "LOW")],
                  max_severity="HIGH", source_file="gradle.lockfile", status="fixable")
    assert orchestrator.commit_message(f, ["1.10.0"]) == f"fix(deps): bump {TEXT_PKG} 1.9 -> 1.10.0 (CVE-1, CVE-2)"
    assert orchestrator.commit_message(f, []).endswith("1.9 -> removed (CVE-1, CVE-2)")


def test_parse_result_takes_the_last_result_line():
    out = 'noise\n{"type": "system"}\n{"type": "result", "subtype": "success", "session_id": "s"}\n'
    assert claude_code.parse_result(out)["session_id"] == "s"
    with pytest.raises(Exception):
        claude_code.parse_result("no json here")


def test_prompts_have_no_unfilled_placeholders():
    fix = agent.render("fix", package="p", installed_version="1", artifact="a", cves="- c",
                       fixed_versions="`2`", allowed_files="x")
    repair = agent.render("repair", package="p", attempt="2", max_attempts="3", failed_check="rescan",
                          reason="r", details="", fixed_versions="`2`", allowed_files="x")
    assert "$" not in fix and "$" not in repair


def test_subscription_token_when_no_api_key(run, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-test")
    code, result = run.play(run.bump_text(), extra=["--only", TEXT])
    assert code == 0 and result.auth == "subscription"
    (call,) = run.calls_made()
    assert "--safe-mode" in call["argv"] and "--bare" not in call["argv"]
    assert "CLAUDE_CODE_OAUTH_TOKEN" in call["env"] and "ANTHROPIC_API_KEY" not in call["env"]


def test_api_key_wins_and_the_token_is_not_passed_on(run, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-test")
    code, result = run.play(run.bump_text(), extra=["--only", TEXT])
    assert code == 0 and result.auth == "api-key"
    (call,) = run.calls_made()
    assert "--bare" in call["argv"] and "--safe-mode" not in call["argv"]
    assert "ANTHROPIC_API_KEY" in call["env"] and "CLAUDE_CODE_OAUTH_TOKEN" not in call["env"]


def test_no_credential_is_a_tool_error(run, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    code, result = run.play(run.bump_text(), extra=["--only", TEXT])
    assert code == 2 and result is None and run.calls_made() == []


# --- the opencode harness -----------------------------------------------------

OLLAMA = "http://ollama.test:11434"


def opencode(run, *more, model="qwen3.5:4b"):
    return ["--harness", "opencode", "--model", model, "--ollama-url", OLLAMA,
            "--opencode", str(run.claude), *more]


def test_opencode_fix_command_and_environment(run, monkeypatch):
    monkeypatch.setenv("OLLAMA_API_KEY", "dingo-token")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs-secret")
    code, result = run.play(run.bump_text(), extra=opencode(run, "--only", TEXT, "--max-turns", "7"))
    assert code == 0
    assert (result.harness, result.model, result.auth) == ("opencode", "qwen3.5:4b", "api-key")
    (text,) = result.findings
    assert (text.status, text.attempts) == ("fixed", 1)
    assert (text.sessions[0].session_id, text.sessions[0].turns, text.sessions[0].stop_reason) == \
        ("ses_oc1", 3, "success")
    (call,) = run.calls_made()
    assert call["argv"] == ["run", "--format", "json", "--model", "ollama/qwen3.5:4b", "--title", "cve-autofix"]
    assert "CVE-2022-42889 (CRITICAL)" in call["stdin"] and call["cwd"] == str(run.repo)
    # Only the Ollama token: no Claude credential, no CI secrets.
    assert "OLLAMA_API_KEY" in call["env"]
    assert "ANTHROPIC_API_KEY" not in call["env"] and "GITHUB_TOKEN" not in call["env"]
    config = json.loads(call["config"])
    options = config["provider"]["ollama"]["options"]
    assert options == {"baseURL": f"{OLLAMA}/v1", "headers": {"X-API-Key": "{env:OLLAMA_API_KEY}"}}
    assert list(config["permission"])[0] == "*" and config["permission"]["*"] == "deny"
    assert config["permission"]["bash"] == {"*": "deny", "./gradlew": "allow", "./gradlew *": "allow"}
    assert config["agent"]["build"]["steps"] == 7 and config["share"] == "disabled"


def test_opencode_repair_continues_the_session(run):
    failing = {"files": {"gradle/libs.versions.toml": 'commons-text = "1.10.0"\n'},
               "gradle": {"xml": _junit(6, 1), "exit": 1}}
    code, result = run.play(failing, run.bump_text(), extra=opencode(run, "--only", TEXT))
    assert code == 0 and result.findings[0].status == "fixed"
    first, second = run.calls_made()
    assert "--session" not in first["argv"]
    assert second["argv"][-2:] == ["--session", "ses_oc1"]
    assert "Failed check: build_and_tests" in second["stdin"]


def test_opencode_without_a_token_and_unreachable_ollama(run):
    down = {"exit": 1, "stderr": "Cannot connect to API: ECONNREFUSED"}
    code, result = run.play(down, down, extra=opencode(run, "--only", TEXT))
    assert code == 0 and result.auth == "none"
    (text,) = result.findings
    assert (text.status, text.attempts) == ("error", 0)
    assert text.reason == "agent: opencode exited with 1: Cannot connect to API: ECONNREFUSED"
    config = json.loads(run.calls_made()[0]["config"])
    assert config["provider"]["ollama"]["options"] == {"baseURL": f"{OLLAMA}/v1"}
    assert run.clean()


@pytest.mark.parametrize("extra", [
    ["--harness", "opencode", "--model", "claude-opus-5-5", "--ollama-url", OLLAMA],
    ["--harness", "opencode", "--model", "qwen3.5:4b"],
    ["--harness", "opencode", "--ollama-url", OLLAMA],
    ["--model", "qwen3.5:4b"],
    ["--ollama-url", OLLAMA],
])
def test_harness_and_model_must_match(run, extra):
    with pytest.raises(SystemExit) as e:
        run.play(extra=extra)
    assert e.value.code == 2 and run.calls_made() == []


def test_opencode_events():
    step = '{"type": "step_finish", "sessionID": "s", "part": {"cost": 0.25}}\n'
    text = '{"type": "text", "sessionID": "s", "part": {"text": "bumped it"}}\n'
    events = oc.parse_events("log line\n" + step * 2 + text)
    assert (events.session_id, events.steps, events.cost_usd, events.text) == ("s", 2, 0.5, "bumped it")
    error = '{"type": "error", "sessionID": "s", "error": {"name": "ContextOverflowError"}}\n'
    assert oc.parse_events(step + error).errors == ["ContextOverflowError"]
