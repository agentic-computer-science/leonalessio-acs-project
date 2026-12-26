import json
import stat
import sys
from pathlib import Path

import pytest

from autofix import trivy
from autofix.proc import ToolError

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def V(package, cve, severity="HIGH", version="1.0"):
    return trivy.Vulnerability(package, version, cve, severity, ())


def test_parses_fixture():
    vulns = trivy.load_report(FIXTURES / "payment-trivy.json")
    assert {(v.package, v.installed_version, v.cve) for v in vulns} == {
        ("commons-collections:commons-collections", "3.2.1", "CVE-2015-7501"),
        ("commons-collections:commons-collections", "3.2.1", "CVE-2015-6420"),
        ("org.yaml:snakeyaml", "1.33", "CVE-2022-1471"),
    }
    snake = next(v for v in vulns if v.package == "org.yaml:snakeyaml")
    assert snake.severity == "HIGH" and snake.fixed_versions == ("2.0",)


def test_splits_multiple_fixed_versions():
    vulns = trivy.load_report(FIXTURES / "communication-trivy.json")
    tomcat = [v for v in vulns if v.package == "org.apache.tomcat.embed:tomcat-embed-core"]
    assert ("11.0.15", "10.1.50", "9.0.113") in {v.fixed_versions for v in tomcat}
    assert all(all(f == f.strip() and f for f in v.fixed_versions) for v in vulns)


def test_split_fixed_versions():
    assert trivy.split_fixed_versions("1.2, 1.3,1.4 ") == ("1.2", "1.3", "1.4")
    assert trivy.split_fixed_versions("") == ()
    assert trivy.split_fixed_versions(None) == ()


def test_report_without_results_is_empty():
    assert trivy.parse_report({"SchemaVersion": 2}) == []


@pytest.mark.parametrize("text", ["{not json", '{"foo": 1}', "[]"])
def test_bad_report_is_a_tool_error(tmp_path, text):
    p = tmp_path / "r.json"
    p.write_text(text)
    with pytest.raises(ToolError):
        trivy.load_report(p)


def test_new_vulnerabilities_ignores_known_and_low_severity():
    before = [V("a", "CVE-1"), V("b", "CVE-2", "CRITICAL")]
    after = [
        V("a", "CVE-1", version="2.0"),    # same CVE after a bump: not new
        V("a", "CVE-3", "CRITICAL"),       # new
        V("c", "CVE-2", "HIGH"),           # known CVE, different package: new
        V("d", "CVE-4", "MEDIUM"),         # too low
        V("a", "CVE-3", "CRITICAL", "3"),  # duplicate key
    ]
    assert [(v.package, v.cve) for v in trivy.new_vulnerabilities(before, after)] == [
        ("a", "CVE-3"), ("c", "CVE-2"),
    ]


def test_remaining_cves():
    after = [V("a", "CVE-2"), V("a", "CVE-9"), V("b", "CVE-1")]
    assert trivy.remaining_cves(after, "a", ["CVE-1", "CVE-2"]) == ["CVE-2"]
    assert trivy.remaining_cves(after, "c", ["CVE-1"]) == []


def _fake_trivy(tmp_path, report_text, exit_code=0):
    """A stand-in trivy that records its arguments and writes `report_text`."""
    script = tmp_path / "fake-trivy"
    args_file = tmp_path / "trivy-args.json"
    script.write_text(f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
open({str(args_file)!r}, "w").write(json.dumps(args))
out = args[args.index("--output") + 1]
open(out, "w").write({report_text!r})
sys.exit({exit_code})
""")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, args_file


def test_scan_fs_runs_without_db_update(tmp_path):
    report = (FIXTURES / "payment-trivy.json").read_text()
    script, args_file = _fake_trivy(tmp_path, report)
    out = tmp_path / "out" / "after.json"
    vulns = trivy.scan_fs(tmp_path, out, trivy=str(script), cache_dir=tmp_path / "cache")
    assert len(vulns) == 3 and out.exists()
    args = json.loads(args_file.read_text())
    assert args[0] == "fs" and args[-1] == "."
    assert "--skip-db-update" in args and "--skip-java-db-update" in args
    assert "--skip-version-check" in args and "--disable-telemetry" in args
    assert args[args.index("--cache-dir") + 1] == str((tmp_path / "cache").resolve())


def test_scan_fs_failure_is_a_tool_error(tmp_path):
    script, _ = _fake_trivy(tmp_path, "{}", exit_code=1)
    with pytest.raises(ToolError, match="trivy failed"):
        trivy.scan_fs(tmp_path, tmp_path / "after.json", trivy=str(script))


def test_missing_trivy_is_a_tool_error(tmp_path):
    with pytest.raises(ToolError, match="No such file"):
        trivy.scan_fs(tmp_path, tmp_path / "after.json", trivy=str(tmp_path / "nope"))
