"""Data contracts: one dataclass per JSON file the jobs pass to each other.

Every script reads and writes these files through `load` and `save`, never
with ad-hoc dicts. Change a contract here first, then update docs/PLAN.md.

`scan/trivy-before.json` is Trivy's own JSON output and is parsed in
`autofix/trivy.py`, not modelled here. `pr/report.md` is Markdown.
"""

from __future__ import annotations

import dataclasses
import json
import types
import typing
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal, TypeVar


class ExitCode(IntEnum):
    """Exit codes shared by every script."""

    PASSED = 0
    CHECK_FAILED = 1
    TOOL_ERROR = 2  # timeout, missing tool, bad input


# Artifact paths, relative to the job's working directory.
FINDINGS_PATH = "scan/findings.json"
BASELINE_PATH = "scan/baseline.json"
TRIVY_BEFORE_PATH = "scan/trivy-before.json"
PATCHES_DIR = "fix/patches"
RESULT_PATH = "fix/result.json"
VERIFY_PATH = "verify/verify.json"
IMAGE_SCAN_PATH = "image/image-scan.json"
REPORT_PATH = "pr/report.md"

FINDINGS_SCHEMA = 1

Severity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_ORDER: dict[str, int] = {
    "UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4,
}
Ecosystem = Literal["gradle", "npm"]
CheckName = Literal["diff_scope", "build_and_tests", "rescan"]


def _omit_if_none() -> Any:
    """An optional field that is left out of the JSON when it is None."""
    return field(default=None, metadata={"omit_if_none": True})


# --- scan/findings.json (run-scan) ------------------------------------------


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


# --- scan/baseline.json (run-scan) ------------------------------------------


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


# --- image/image-scan.json (image_scan.py) ----------------------------------


@dataclass
class ImageVulnerability:
    cve: str
    package: str
    installed_version: str
    fixed_version: str | None
    severity: Severity


@dataclass
class ImageScan:
    image_digest: str
    base_image: str
    os_findings: list[ImageVulnerability]  # fixable only; needs human review
    library_findings: list[ImageVulnerability]
    mismatches: list[ImageVulnerability]  # in the image, not in the lockfile scan


# --- serialization -----------------------------------------------------------


class ContractError(ValueError):
    """A JSON document doesn't match its contract (exit code 2: bad input)."""


T = TypeVar("T")


def to_dict(obj: Any) -> dict[str, Any]:
    """Convert a contract dataclass to plain JSON data, in field order."""
    if not dataclasses.is_dataclass(obj) or isinstance(obj, type):
        raise TypeError(f"not a contract instance: {obj!r}")
    return _encode(obj)


def _encode(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        out: dict[str, Any] = {}
        for f in dataclasses.fields(value):
            v = getattr(value, f.name)
            if v is None and f.metadata.get("omit_if_none"):
                continue
            out[f.name] = _encode(v)
        return out
    if isinstance(value, list):
        return [_encode(v) for v in value]
    return value


def from_dict(cls: type[T], data: Any) -> T:
    """Build a contract dataclass from JSON data, checking every field."""
    return _decode(cls, data, cls.__name__)


def _decode(tp: Any, value: Any, path: str) -> Any:
    origin = typing.get_origin(tp)

    if origin is typing.Union or origin is types.UnionType:
        args = typing.get_args(tp)
        if value is None:
            if type(None) in args:
                return None
            raise ContractError(f"{path}: must not be null")
        (inner,) = [a for a in args if a is not type(None)]
        return _decode(inner, value, path)

    if origin is Literal:
        allowed = typing.get_args(tp)
        if not any(type(value) is type(a) and value == a for a in allowed):
            raise ContractError(f"{path}: {value!r} is not one of {list(allowed)}")
        return value

    if origin is list:
        if not isinstance(value, list):
            raise ContractError(f"{path}: expected a list, got {type(value).__name__}")
        (item,) = typing.get_args(tp)
        return [_decode(item, v, f"{path}[{i}]") for i, v in enumerate(value)]

    if dataclasses.is_dataclass(tp):
        return _decode_dataclass(tp, value, path)

    if tp is bool:
        ok = isinstance(value, bool)
    elif tp is int:
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif tp is float:
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        value = float(value) if ok else value
    elif tp is str:
        ok = isinstance(value, str)
    else:
        raise TypeError(f"{path}: unsupported contract type {tp!r}")
    if not ok:
        raise ContractError(
            f"{path}: expected {tp.__name__}, got {type(value).__name__}"
        )
    return value


def _decode_dataclass(cls: type, value: Any, path: str) -> Any:
    if not isinstance(value, dict):
        raise ContractError(f"{path}: expected an object, got {type(value).__name__}")
    hints = typing.get_type_hints(cls)
    fields = {f.name: f for f in dataclasses.fields(cls)}
    unknown = sorted(set(value) - set(fields))
    if unknown:
        raise ContractError(f"{path}: unknown field(s) {unknown}")
    kwargs = {}
    for name, f in fields.items():
        if name not in value:
            if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
                raise ContractError(f"{path}: missing field {name!r}")
            continue
        kwargs[name] = _decode(hints[name], value[name], f"{path}.{name}")
    return cls(**kwargs)


def dumps(obj: Any) -> str:
    """The canonical text of a contract file: 2-space indent, final newline."""
    return json.dumps(to_dict(obj), indent=2, ensure_ascii=False) + "\n"


def save(obj: Any, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(obj), encoding="utf-8")


def load(cls: type[T], path: str | Path) -> T:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ContractError(f"{path}: {e}") from e
    return from_dict(cls, data)
