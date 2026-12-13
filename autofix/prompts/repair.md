The pipeline checked your change for `$package` and it did not count as a fix. This is attempt $attempt of $max_attempts.

## Failed check: $failed_check

$reason
$details
## What to do

Fix the cause above, keeping to the same rules as before:

- change only $allowed_files;
- never touch tests, the Gradle wrapper, `settings.gradle.kts`, the `Dockerfile` or CI files, and never skip or weaken tests;
- run `./gradlew resolveAndLockAll --write-locks`, then `./gradlew build`;
- stop when the build passes and `gradle.lockfile` shows `$package` at a fixed version ($fixed_versions), or explain in one short paragraph why the fix can't be done.
