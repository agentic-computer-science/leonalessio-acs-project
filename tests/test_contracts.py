"""Every example in docs/PLAN.md "Data contracts" round-trips through contracts.py."""

import json
import re
from pathlib import Path

import pytest

from autofix import contracts as c

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "contracts"

EXAMPLES = [
    ("findings.json", c.Findings),
    ("baseline.json", c.Baseline),
    ("verify.json", c.VerifyResult),
    ("result.json", c.FixResult),
    ("image-scan.json", c.ImageScan),
]


@pytest.mark.parametrize("name,cls", EXAMPLES)
def test_example_round_trips(name, cls, tmp_path):
    original = json.loads((FIXTURES / name).read_text())
    obj = c.from_dict(cls, original)
    assert isinstance(obj, cls)
    assert c.to_dict(obj) == original

    out = tmp_path / "nested" / name
    c.save(obj, out)
    assert c.load(cls, out) == obj
    assert out.read_text() == c.dumps(obj)


def test_plan_examples_match_fixtures():
    """The JSON blocks in docs/PLAN.md are the findings and verify fixtures."""
    blocks = re.findall(r"```json\n(.*?)\n```", (ROOT / "docs/PLAN.md").read_text(), re.S)
    assert [json.loads(b) for b in blocks] == [
        json.loads((FIXTURES / "findings.json").read_text()),
        json.loads((FIXTURES / "verify.json").read_text()),
    ]


def test_check_that_did_not_run_keeps_null_and_omits_unused_fields():
    v = c.load(c.VerifyResult, FIXTURES / "verify.json")
    rescan = v.checks[2]
    assert rescan.passed is None
    assert c.to_dict(rescan) == {"name": "rescan", "passed": None}
    assert v.checks[1].tests == c.TestCounts(total=41, failed=2, skipped=0)


def test_typed_access():
    f = c.load(c.Findings, FIXTURES / "findings.json").findings[0]
    assert f.cves[0] == c.Cve(id="CVE-2022-42889", severity="CRITICAL")
    assert c.SEVERITY_ORDER[f.max_severity] == 4


def _findings():
    return json.loads((FIXTURES / "findings.json").read_text())


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda d: d.update(extra=1), "unknown field"),
        (lambda d: d.pop("repo"), "missing field 'repo'"),
        (lambda d: d.update(schema=2), "not one of"),
        (lambda d: d.update(schema=True), "not one of"),
        (lambda d: d["findings"][0].update(status="maybe"), "findings[0].status"),
        (lambda d: d["findings"][0]["cves"][0].update(severity="high"), "severity"),
        (lambda d: d["findings"][0].update(fixed_versions="1.10.0"), "expected a list"),
        (lambda d: d.update(base_commit=None), "base_commit: expected str, got NoneType"),
        (lambda d: d["findings"][0].update(id=None), "findings[0].id: expected str"),
        (lambda d: d.update(findings={}), "expected a list"),
    ],
)
def test_rejects_bad_input(mutate, message):
    data = _findings()
    mutate(data)
    with pytest.raises(c.ContractError, match=re.escape(message)):
        c.from_dict(c.Findings, data)


def test_bool_is_not_an_int():
    data = json.loads((FIXTURES / "baseline.json").read_text())
    data["tests"]["total"] = True
    with pytest.raises(c.ContractError, match="tests.total"):
        c.from_dict(c.Baseline, data)


def test_int_is_accepted_as_float():
    data = json.loads((FIXTURES / "result.json").read_text())
    data["findings"][0]["sessions"][0]["seconds"] = 143
    s = c.from_dict(c.FixResult, data).findings[0].sessions[0]
    assert s.seconds == 143.0 and isinstance(s.seconds, float)


def test_load_bad_json_is_a_contract_error(tmp_path):
    p = tmp_path / "broken.json"
    p.write_text("{not json")
    with pytest.raises(c.ContractError):
        c.load(c.Findings, p)
    with pytest.raises(c.ContractError):
        c.load(c.Findings, tmp_path / "missing.json")


def test_exit_codes():
    assert [int(e) for e in c.ExitCode] == [0, 1, 2]
