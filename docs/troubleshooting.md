# Troubleshooting

Start with an independent copy of work that matters. Stop other writers while investigating. The demo operates only in its own temporary folders.

## The demo stops

Run `python3 --version` and `git --version`. From the folder containing `pecia.py`, use `python3 examples/interrupted_evaluation.py`. On Windows use `python`. You need permission to create, write, and remove a temporary repository. Choose a short local temporary path if Git reports `$GIT_DIR too big`. If the command times out or you see a permissions error, the output may describe only part of the run. For a successful run, look for the final `PASS` line and exit status 0. If you used `--json`, the script prints data in place of the text summary. Check for exit status 0 and [compare the fields](../ACCEPTANCE.md#read-the-evidence).

The demo includes a deliberately incomplete capture. The script checks the individual command exits and returns success only when recovery both reports the gap and leaves the older result out of the working tree. An unexpected failure of the outer script deserves investigation.

## The result is missing or looks stale

1. Save existing results elsewhere. Record the path and expected hash from the original run if available.
2. Inspect `status` and `recover plan latest --json`. Look for `never_stored`, `unrecoverable`, `excluded_tracked`, `capture_failures`, and `later_recovery`. A different problem can already make a report incomplete.
3. Check `artifacts.include_globs`, exclusions, size limits, directory pruning, and permissions. The `artifacts` section must be an object. Inspect the policy again after recovery because the recovered files may include an invalid older policy.
4. If the latest version was never captured, rebuild the output from verified source and inputs. A valid older file can carry the wrong result. Changing the policy later cannot recover missing bytes.

If the console says a failure could not be recorded, save that output separately. The message may also promise future reporting. Check independently for the record before assuming it exists. Avoid `recover ack` until you have inspected and preserved every affected version.

## Recovery keeps a different file or refuses to restore it

Keep the newer file. Use `recover inspect SNAPSHOT_ID` to examine captured content in a separate worktree. Inspect the diff and reconcile manually. This can run Git filters. If the filesystem lacks hard links, missing-file recovery can refuse. A change only to an executable bit may need manual repair.

A retained inspection may hold changes. Review and preserve them before any discard. Avoid mounts inside inspection or scratch directories because cleanup can traverse them. See [filesystem and trust boundaries](limitations.md#trust-and-filesystem-boundaries).

## Hooks disappeared, or a writer was admitted unexpectedly

Check the actual launch directory, project trust, hook approval, interpreter, and guard observations. A session started in a subfolder may lack coverage. Keep other writers stopped until you understand the state. `doctor` can start installed agent programs for version checks and can print local configuration. Use it only in an appropriate environment.

A clean or stash operation can remove ignored hook files. Preserve customized settings and inspect stashes first. A launch may rewrite recorded root hooks before a later lease refusal, or when a stash query has failed. An automatic rewrite cannot reconstruct all custom settings. A stash may conflict with regenerated runtime files. Review everything before restoring a stash or updating hooks.

## A test fails

Check which distribution you have. The November 3 preview omitted two tables needed by historical tests. This edition contains a [public register](../ACCEPTANCE.md#deferred-register) and [focused checks](../ACCEPTANCE.md#reproduce-the-public-checks). A failure still matters. Record the command, test method, Python and Git versions, and a minimal sanitized reproduction. Never upload credentials, personal paths, runtime state, or an entire Git directory.
