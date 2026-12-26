"""Git helpers: what changed since the base commit, whether it may, and the fix loop's commits."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from autofix.proc import ToolError, run

GIT_TIMEOUT = 60  # seconds

# Commits are made by the pipeline, never by the agent
AUTHOR = ["-c", "user.name=cve-autofix", "-c", "user.email=cve-autofix@users.noreply.github.com"]

# The only paths a fix may change. Everything else, including the plan's
# forbidden paths (src/test/**, gradle/wrapper/**, gradlew*, settings.gradle.kts,
# .github/**, Dockerfile), fails the diff-scope check.
BUILD_SCRIPT = "build.gradle.kts"
ALLOWED = ["gradle/libs.versions.toml", "gradle.lockfile", BUILD_SCRIPT, "src/main/**"]


def _git(repo: str | Path, *args: str) -> str:
    """Run a git command and return its output; a failure raises ToolError."""
    result = run(["git", *args], cwd=repo, timeout=GIT_TIMEOUT, merge_stderr=False)
    if result.returncode != 0:
        raise ToolError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.output


def resolve_commit(repo: str | Path, ref: str) -> str:
    """The full SHA of the commit `ref` points to."""
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").strip()


def changed_files(repo: str | Path, base: str) -> list[str]:
    """Paths that differ between `base` and the working tree, untracked files included.

    Committed, staged and unstaged changes all count, and a rename counts as
    both its old and its new path.
    """
    tracked = _git(repo, "diff", "--name-only", "--no-renames", base, "--")
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard")
    return sorted(set((tracked + untracked).splitlines()))


def _matches(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        return path.startswith(pattern.removesuffix("**"))
    return path == pattern


@dataclass
class DiffScope:
    files: list[str]  # changed paths outside ALLOWED
    flags: list[str]  # allowed changes a reviewer should look at

    @property
    def passed(self) -> bool:
        return not self.files


def check_diff_scope(paths: list[str]) -> DiffScope:
    """Check the changed paths against ALLOWED."""
    outside = [p for p in paths if not any(_matches(p, a) for a in ALLOWED)]
    flags = ["build-script-changed"] if BUILD_SCRIPT in paths else []
    return DiffScope(files=outside, flags=flags)


# --- the fix loop: snapshot, commit, revert, patches -------------------------


def head(repo: str | Path) -> str:
    """The full SHA of the current commit."""
    return resolve_commit(repo, "HEAD")


def is_clean(repo: str | Path) -> bool:
    """No staged, unstaged or untracked (non-ignored) changes."""
    return _git(repo, "status", "--porcelain", "--untracked-files=all").strip() == ""


def commit_all(repo: str | Path, message: str) -> str:
    """Stage every change, ignored files excepted, commit it, and return the new commit."""
    _git(repo, "add", "--all")
    _git(repo, *AUTHOR, "commit", "--no-verify", "--quiet", "-m", message)
    return head(repo)


def revert_to(repo: str | Path, snapshot: str) -> None:
    """Drop every change since `snapshot`: `git reset --hard` plus `git clean -fd`."""
    _git(repo, "reset", "--hard", "--quiet", snapshot)
    _git(repo, "clean", "-fd", "--quiet")


def format_patch(repo: str | Path, base: str, out_dir: str | Path) -> list[Path]:
    """One patch per commit in base..HEAD, written to `out_dir` (emptied first)."""
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.patch"):
        old.unlink()
    listing = _git(repo, "format-patch", f"{base}..HEAD", "-o", str(out))
    return [Path(p) for p in listing.splitlines()]
