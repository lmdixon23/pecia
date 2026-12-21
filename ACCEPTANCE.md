# What has been checked

This experimental package demonstrates two outcomes in disposable repositories. Keep independent backups. The example covers manual snapshots and sequential edits. Broader recovery and agent behavior remain unresolved.

## Read the evidence

The [recorded JSON](docs/demo-result.json) comes from a local Windows run of the same Python program and demo script. The selected metrics matched the captured file byte for byte. The newer note stayed intact. In the second case, the metrics file remained absent and the command reported incomplete recovery.

Try comparing these fields before interpreting a successful exit.

- `recovery.captured` and `recovery.restored` match.
- `incomplete_capture.never_captured` has that same digest. The demo recorded it independently before it removed its own file.
- `incomplete_capture.available_older` comes from a file the demo restored before it introduced the policy error. Its hash matches `recovery.baseline` and differs from the missing result.
- `incomplete_capture.file_exists` is false. The older version stayed out of the workspace.

An exit code or a matching accuracy score alone cannot establish any of these facts.

## Compatibility and evidence

| Environment or feature | Evidence | Limit |
|---|---|---|
| Python 3.10+ and Git 2.27+ | Stated minimums | Minimum versions have not been exercised together for this edition. |
| Windows, Python 3.14.5, Git 2.51.2 | Local manual-capture demo and focused public checks on the program used here | Full Windows qualification remains open, including timestamp-preserving edits. |
| Linux, Python 3.13.18, Git 2.43 | Preserved development logs for the same program show 1,167 passes and 16 skips out of 1,183 tests. | Different documentation and distribution. This presentation has no full-suite result. |
| macOS, reftable, and filesystems without hard links | Insufficient evidence | Avoid inferring behavior from ordinary file-backed Git repositories. |
| Agent integration | Optional and outside this demo | Actual guard coverage outside the repository root remains unresolved. |

The historical development comparison counted 1,083 baseline methods and 100 added methods. In the recorded pre-repair runs, 89 of those methods failed and 11 passed as controls. All 100 passed when the repairs were combined. Some of those tests check setup or internal state. The totals alone cannot tell you how recovery will behave in your own repository.

## Reproduce the public checks

From the package root, use `python` on Windows or `python3` on POSIX. Run these commands in a trusted directory. These focused examples need no agent configuration.

```sh
python3 examples/interrupted_evaluation.py --json
python3 -m unittest discover -s tests -p test_public_contract.py -v
```

The [walkthrough](docs/quickstart.md) explains why the second experiment expects a nonzero recovery status. The public contract checks use actual file contents and controlled document omissions. To run the original two cross-document checks from the package root, use the following command.

```sh
python3 -m unittest discover -s tests -p test_rc14_regressions.py -k TestKnownLimitsNameEveryDeferral -v
```

The full development suite uses `python3 -m unittest discover -s tests -v`. Review the environment and tests first. Some tests create disposable hooks, use stand-ins, and call diagnostics that can invoke installed agent programs with `--version`. Use a clean environment without agent executables on PATH, an empty Git configuration, and dedicated temporary and home directories. The optional real-agent tools have separate requirements. See the [user guide](docs/guide.md).

## Deferred register

Use this table to find the limits of a behavior you care about. The last column gives the wording in the [README](README.md#known-limits). Each link in the middle column explains when the issue can arise. The demo covers only some of those situations.

| ID | Details | README wording |
|---|---|---|
| History | [History placement](docs/limitations.md#recovery-and-history) | Missing history |
| Capture | [Designation gaps](docs/limitations.md#what-may-not-be-captured) | Incomplete capture |
| Reload | [Policy reload](docs/limitations.md#important-unresolved-cases) | Live policy changes |
| Timestamps | [Content checks](docs/limitations.md#important-unresolved-cases) | Same-size rewrites |
| Exclusions | [Excluded names](docs/limitations.md#what-may-not-be-captured) | Excluded tracked files |
| Concurrency | [Restoration races](docs/limitations.md#restoring-and-inspecting-files) | Concurrent edits |
| Drafts | [History and acknowledgment](docs/limitations.md#recovery-and-history) | Earlier discarded drafts |
| Discovery | [Agent discovery](docs/limitations.md#agent-guards-and-worktrees) | Unloaded agent hooks |
| Stashes | [Missing hooks](docs/limitations.md#agent-guards-and-worktrees) | Hook repair and stashes |
| Records | [Unrecorded failures](docs/limitations.md#important-unresolved-cases) | Failed capture records |
| Privacy | [Local metadata](docs/limitations.md#storage-privacy-and-sharing) | Local snapshot privacy |
| Filesystems | [Storage constraints](docs/limitations.md#platform-and-diagnostic-limits) | Filesystem constraints |

## What remains outside the demonstrated behavior

The demo leaves these questions open. If your work depends on one of them, keep an independent copy of the files you need.

Deferred recovery scenarios

| ID | What remains uncertain |
|---|---|
| History | Can a dropped version be placed correctly when Git cannot record a history marker? |
| Capture | Which files are affected if part of a designated directory cannot be read? |
| Reload | Will a running watcher retain the last valid designation after a malformed edit? |
| Timestamps | Will a same-size rewrite survive before the next periodic recheck? |
| Exclusions | Can the user see every excluded path when a capture also failed? |
| Concurrency | Can another process write between the final comparison and replacement? |
| Drafts | Can an acknowledged gap obscure the relationship between old and new drafts? |

Deferred coordination and storage scenarios

| ID | What remains uncertain |
|---|---|
| Discovery | Which guards actually load in nested directories and worktrees? |
| Stashes | Can a refused launch or a failed stash inquiry still lead to hook writes? |
| Records | What remains visible if a failed capture cannot be recorded? |
| Privacy | Which local metadata and file contents would an explicit mirror expose? |
| Filesystems | Can recovery complete on a long path or a filesystem with restricted linking? |

## How to read the register

The [limitations guide](docs/limitations.md) discusses additional cases. Two existing tests compare the register with the README and the questions above. The new documentation checks also catch missing rows, broken section links, and advice that falls below a minimum word count. Passing these checks says nothing about whether a particular file will be recovered or a hook will run.
