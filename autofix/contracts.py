"""Data contracts: one dataclass per JSON file the jobs pass to each other.

Every script reads and writes these files through `load` and `save`, never
with ad-hoc dicts. Change a contract here first, then update docs/PLAN.md.

`scan/trivy-before.json` is Trivy's own JSON output and is parsed in
`autofix/trivy.py`, not modelled here. `pr/report.md` is Markdown.
"""

from __future__ import annotations

import dataclasses
import json
import typing
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal


class ExitCode(IntEnum):
    """Exit codes shared by every script."""

    PASSED = 0
    CHECK_FAILED = 1
    TOOL_ERROR = 2  # timeout, missing tool, bad input


# The scan's output files, relative to the job's working directory.
FINDINGS_PATH = "scan/findings.json"
BASELINE_PATH = "scan/baseline.json"
TRIVY_BEFORE_PATH = "scan/trivy-before.json"

FINDINGS_SCHEMA = 1

Severity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_ORDER: dict[str, int] = {
    "UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4,
}
Ecosystem = Literal["gradle"]
CheckName = Literal["diff_scope", "build_and_tests", "rescan"]


def _omit_if_none() -> Any:
    """An optional field that is left out of the JSON when it is None."""
    return field(default=None, metadata={"omit_if_none": True})


# --- scan/findings.json (scan.py) -------------------------------------------


@dataclass
class Cve:
    id: str
    severity: Severity


@dataclass
class Finding:
    """One package with all its CVEs."""

    id: str  # "<ecosystem>:<package>"
    ecosystem: Ecosystem
    package: str
    installed_version: str
    fixed_versions: list[str]  # as Trivy writes them; the agent picks one
    cves: list[Cve]
    max_severity: Severity
    source_file: str
    status: Literal["fixable", "no-fix"]


@dataclass
class Findings:
    schema: Literal[1]
    repo: str
    base_commit: str
    trivy_version: str
    findings: list[Finding]


# --- scan/baseline.json (scan.py) -------------------------------------------


@dataclass
class TestCounts:
    __test__ = False  # not a pytest test class

    total: int
    failed: int
    skipped: int


@dataclass
class Baseline:
    base_commit: str
    build_ok: bool
    tests: TestCounts
    gradle_version: str
    java_version: str


# --- verify/verify.json (verify.py) -----------------------------------------


@dataclass
class Check:
    """One check; `passed` is None when the check didn't run."""

    name: CheckName
    passed: bool | None
    reason: str | None = _omit_if_none()  # one line on why the check failed
    flags: list[str] | None = _omit_if_none()  # diff_scope
    files: list[str] | None = _omit_if_none()  # diff_scope: paths outside the allowed set
    tests: TestCounts | None = _omit_if_none()  # build_and_tests
    failing_tests: list[str] | None = _omit_if_none()  # build_and_tests
    log_tail: str | None = _omit_if_none()  # build_and_tests


@dataclass
class FindingStatus:
    id: str
    status: Literal["fixed", "still-vulnerable"]
    remaining_cves: list[str]


@dataclass
class NewVulnerability:
    """A HIGH or CRITICAL CVE that wasn't in trivy-before.json."""

    cve: str
    package: str
    installed_version: str
    severity: Severity


@dataclass
class VerifyResult:
    mode: Literal["finding", "all"]
    finding_id: str | None  # None in --all mode
    passed: bool
    failed_check: CheckName | None
    checks: list[Check]
    findings: list[FindingStatus]
    new_vulnerabilities: list[NewVulnerability]


# --- fix/result.json (orchestrator) -----------------------------------------


@dataclass
class Session:
    """One agent run: attempt 1 starts a session, later attempts resume it."""

    session_id: str
    attempt: int
    turns: int
    cost_usd: float
    seconds: float
    # claude-code: claude's result subtype, e.g. "success", "error_max_turns";
    # opencode: "success", "max_steps" or "error"
    stop_reason: str
    verified: bool | None  # verify.py's verdict on this attempt; None if it didn't run


@dataclass
class FindingResult:
    id: str
    # skipped: never started because the run budget was spent
    status: Literal["fixed", "fixed-by-earlier", "reverted", "no-fix", "skipped", "error"]
    attempts: int
    sessions: list[Session]
    last_failed_check: CheckName | None
    fixed_version: str | None  # the locked version after the fix ("fixed" only)
    commit: str | None  # the fix commit ("fixed" only)
    reason: str | None = _omit_if_none()  # one line for "reverted", "skipped" and "error"


@dataclass
class FixResult:
    harness: Literal["claude-code", "opencode"]
    model: str
    # api-key: an API key or token was used (for Claude Code, cost_usd is what
    # was billed); subscription: cost_usd is Claude Code's estimate, and the
    # subscription's usage limits applied; none: a local Ollama without a token
    auth: Literal["api-key", "subscription", "none"]
    findings: list[FindingResult]


# --- reading and writing ----------------------------------------------------


class ContractError(ValueError):
    """A JSON document doesn't match its contract (exit code 2: bad input)."""


def save(obj: Any, path: str | Path) -> None:
    """Write a contract object to a JSON file, creating its folder if needed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(obj), encoding="utf-8")


def load[T](cls: type[T], path: str | Path) -> T:
    """Read a JSON file into the contract class `cls`, checking every field."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ContractError(f"{path}: {e}") from e
    return from_dict(cls, data)


def dumps(obj: Any) -> str:
    """The canonical text of a contract file: 2-space indent, final newline."""
    return json.dumps(to_dict(obj), indent=2, ensure_ascii=False) + "\n"


def to_dict(obj: Any) -> dict[str, Any]:
    """Convert a contract object to plain JSON data, in field order."""
    out = {}
    for f in dataclasses.fields(obj):
        value = getattr(obj, f.name)
        if value is None and f.metadata.get("omit_if_none"):
            continue
        out[f.name] = _encode(value)
    return out


def _encode(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return to_dict(value)
    if isinstance(value, list):
        return [_encode(item) for item in value]
    return value


def from_dict[T](cls: type[T], data: Any) -> T:
    """Build a contract object from JSON data, checking every field."""
    return _decode_object(cls, data, cls.__name__)


def _decode_object(cls: type, data: Any, path: str) -> Any:
    """Check a JSON object against a contract class. `path` is for error messages."""
    if not isinstance(data, dict):
        raise ContractError(f"{path}: expected an object, got {type(data).__name__}")

    field_types = typing.get_type_hints(cls)
    unknown = sorted(set(data) - set(field_types))
    if unknown:
        raise ContractError(f"{path}: unknown field(s) {unknown}")

    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name in data:
            kwargs[f.name] = _decode(field_types[f.name], data[f.name], f"{path}.{f.name}")
        elif f.default is dataclasses.MISSING:
            raise ContractError(f"{path}: missing field {f.name!r}")
    return cls(**kwargs)


def _decode(expected: Any, value: Any, path: str) -> Any:
    """Check one JSON value against the type its field is declared with."""
    if dataclasses.is_dataclass(expected):
        return _decode_object(expected, value, path)

    args = typing.get_args(expected)  # e.g. (str, NoneType) for `str | None`

    if type(None) in args:  # `X | None`
        if value is None:
            return None
        (inner,) = [a for a in args if a is not type(None)]
        return _decode(inner, value, path)

    if typing.get_origin(expected) is Literal:
        # Compare types too: in Python, True == 1.
        if not any(type(value) is type(a) and value == a for a in args):
            raise ContractError(f"{path}: {value!r} is not one of {list(args)}")
        return value

    if typing.get_origin(expected) is list:
        if not isinstance(value, list):
            raise ContractError(f"{path}: expected a list, got {type(value).__name__}")
        (item_type,) = args
        return [_decode(item_type, v, f"{path}[{i}]") for i, v in enumerate(value)]

    if expected is float and type(value) is int:  # JSON may write 143.0 as 143
        return float(value)
    # Not isinstance: a bool would pass as an int.
    if type(value) is not expected:
        raise ContractError(f"{path}: expected {expected.__name__}, got {type(value).__name__}")
    return value
