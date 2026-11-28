import subprocess

import pytest

from autofix import gitops
from autofix.proc import ToolError


@pytest.mark.parametrize("paths,passed,files,flags", [
    (["gradle/libs.versions.toml", "gradle.lockfile"], True, [], []),
    (["src/main/java/A.java", "src/main/resources/x.yml"], True, [], []),
    (["build.gradle.kts", "gradle.lockfile"], True, [], ["build-script-changed"]),
    (["src/test/java/ATest.java", "gradle.lockfile"], False, ["src/test/java/ATest.java"], []),
    (["gradle/wrapper/gradle-wrapper.properties"], False, ["gradle/wrapper/gradle-wrapper.properties"], []),
    (["gradlew", "gradlew.bat"], False, ["gradlew", "gradlew.bat"], []),
    ([".github/workflows/ci.yml", "Dockerfile", "settings.gradle.kts"], False,
     [".github/workflows/ci.yml", "Dockerfile", "settings.gradle.kts"], []),
    (["README.md"], False, ["README.md"], []),            # not allowed, though not named forbidden
    (["src/mainx/A.java"], False, ["src/mainx/A.java"], []),  # prefix lookalike
    ([], True, [], []),
])
def test_diff_scope(paths, passed, files, flags):
    scope = gitops.check_diff_scope(paths)
    assert (scope.passed, scope.files, scope.flags) == (passed, files, flags)


def git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    for name in ["a.txt", "b.txt", "c.txt"]:
        (tmp_path / name).write_text(name)
    (tmp_path / ".gitignore").write_text("build/\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_changed_files_sees_every_kind_of_change(repo):
    base = gitops.resolve_commit(repo, "HEAD")
    (repo / "a.txt").write_text("changed")
    git(repo, "commit", "-qam", "committed change")
    (repo / "b.txt").write_text("unstaged")
    git(repo, "mv", "c.txt", "d.txt")
    (repo / "new.txt").write_text("untracked")
    (repo / "build").mkdir()
    (repo / "build" / "ignored.txt").write_text("ignored")
    assert gitops.changed_files(repo, base) == ["a.txt", "b.txt", "c.txt", "d.txt", "new.txt"]


def test_unknown_base_is_a_tool_error(repo):
    with pytest.raises(ToolError):
        gitops.resolve_commit(repo, "0" * 40)
