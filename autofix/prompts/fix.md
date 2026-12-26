You are fixing one known-vulnerable dependency in this Gradle (Kotlin DSL) Spring Boot service.
You are in the service's root directory. Edit files only; the pipeline checks, commits or reverts your work afterwards.

## The finding

- Package: `$package`
- Installed version: `$installed_version` (from `gradle.lockfile`)
- CVEs:
$cves
- Fixed versions Trivy lists: $fixed_versions

## What to do

1. Find where the version comes from:
   `./gradlew dependencyInsight --dependency $artifact --configuration runtimeClasspath`
2. Choose the smallest fixed version, on the same major version as `$installed_version` if one of the fixed versions is. Move to a new major version only when no same-major fix exists.
3. Change the version where it is set. The usual fixes:
   - the service declares it: change its version in `gradle/libs.versions.toml`;
   - Spring Boot's BOM manages it: a Spring Boot patch bump in `gradle/libs.versions.toml`, or a managed-version property in `build.gradle.kts` such as `extra["<library>.version"] = "<fixed version>"`;
   - another library pulls it in: a dependency constraint in `build.gradle.kts`.
4. If the new version changes an API the code uses, adapt the code under `src/main/`.
5. Always update the lockfile: `./gradlew resolveAndLockAll --write-locks`
6. Then build and test: `./gradlew build`
7. Stop when the build passes and `gradle.lockfile` shows `$package` at the new version. If the fix can't be done, stop and explain why in one short paragraph.

## Rules

- You may change only: $allowed_files. Any other change fails the fix.
- Never touch tests (`src/test/`), the Gradle wrapper (`gradlew`, `gradle/wrapper/`), `settings.gradle.kts`, the `Dockerfile` or CI files (`.github/`).
- Never skip, disable, filter or weaken tests, and never set `ignoreFailures`: the pipeline counts the tests and compares them with the baseline.
- Don't remove the dependency or exclude it to hide the CVE unless the code no longer needs it.
- The only shell commands you can run are `./gradlew ...` commands, one at a time, without pipes, `&&`, `cd` or redirection. There is no git and no network tool.
- Change only what this one finding needs.
