"""Git helpers. Phase 2: what changed since the base commit, and whether it may."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from autofix.proc import ToolError, run

GIT_TIMEOUT = 60

# The only paths a fix may change. Everything else, including the plan's
# forbidden paths (src/test/**, gradle/wrapper/**, gradlew*, settings.gradle.kts,
# .github/**, Dockerfile), fails the diff-scope check.
ALLOWED = ["gradle/libs.versions.toml", "gradle.lockfile", "build.gradle.kts", "src/main/**"]
BUILD_SCRIPT = "build.gradle.kts"


def _git(repo: str | Path, *args: str) -> str:
    result = run(["git", *args], cwd=repo, timeout=GIT_TIMEOUT, merge_stderr=False)
    if result.returncode != 0:
        raise ToolError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.output


def resolve_commit(repo: str | Path, ref: str) -> str:
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").strip()


def changed_files(repo: str | Path, base: str) -> list[str]:
    """Paths that differ between `base` and the working tree, untracked files included.

    Committed, staged and unstaged changes all count, and a rename counts as
    both its old and its new path.
    """
    tracked = _git(repo, "diff", "--name-only", "--no-renames", base, "--")
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard")
    return sorted({p for p in (tracked + untracked).splitlines() if p})


def _matches(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


@dataclass
class DiffScope:
    passed: bool
    files: list[str] = field(default_factory=list)  # paths outside ALLOWED
    flags: list[str] = field(default_factory=list)


def check_diff_scope(paths: list[str]) -> DiffScope:
    outside = [p for p in paths if not any(_matches(p, a) for a in ALLOWED)]
    flags = ["build-script-changed"] if BUILD_SCRIPT in paths else []
    return DiffScope(passed=not outside, files=outside, flags=flags)
