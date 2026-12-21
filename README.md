# Pecia

Pecia helps you pick up unfinished work when one AI coding session ends and another begins. It uses Git to take local snapshots of uncommitted edits, keeps a record of what you were trying to do, and saves exact copies of files you choose, including results that Git ignores.

**Status:** Experimental, version 0.1.2rc15. Try it in a disposable repository and keep independent backups of anything valuable. Recovery can miss work, and an agent may start without loading its hooks. [See what has been checked](ACCEPTANCE.md).

## Two runs scored 5/6. Which one did you recover?

Imagine you change the threshold in a classifier, run it again, and step away. When you come back, the scoring script and its results file are missing. You have a copy of the results, and the score matches your notes. Is it the right file?

In this example, both versions get five of six predictions right. The first misses a positive on row 3. The second catches it but raises a false alarm on row 4. If you pair the new code with the old results, the accuracy looks right while the explanation is wrong.

[See the six predictions](docs/case-study.md#one-score-two-mistakes) · [Read the recorded output](docs/quickstart.md#expected-output) · [Inspect the demo code](examples/interrupted_evaluation.py)

## Try it in two temporary repositories

You'll need Python 3.10 or later and Git 2.27 or later. If you already have the source from the `main` branch, start in the folder containing `pecia.py`. Otherwise, get a copy first.

```sh
git clone https://github.com/lmdixon23/pecia.git
cd pecia
```

Run the demo with the command for your platform. It uses only Python's standard library and Git. You can leave your own projects and agent settings alone.

**Windows**

```powershell
python examples/interrupted_evaluation.py
```

**macOS and Linux**

```sh
python3 examples/interrupted_evaluation.py
```

The script creates its own files, removes some to simulate an interruption, and cleans up both temporary repositories when it finishes. It never starts an AI agent.

| What happened | What the demo checks |
| --- | --- |
| The scoring script and the ignored metrics file disappeared. | The restored script uses the new threshold, and the metrics match the captured file byte for byte. |
| Someone edited a note after the snapshot. | The newer edit survives even though the note was included in the recovery request. |
| A research question was still open. | A separate request restores the task record with the question still open. |
| In the second repository, a policy error prevented Pecia from saving the latest result. | Pecia names the missing file, reports `incomplete`, and leaves the older copy out of the working tree. |

**Why does the demo print `INCOMPLETE` and then `PASS`?** The first message describes the recovery. The second tells you that the demo saw the behavior it expected. Returning an older file in the second case would hide the loss, so the demo fails if it finds that file on disk.

[Follow the walkthrough](docs/quickstart.md) or [compare the recorded results](docs/demo-result.json). Add `--json` to the demo command to see the hashes from your own run.

## How Pecia decides what to restore

```mermaid
flowchart TD
    W[Working files and task record] --> S[Local snapshot]
    S --> G[Git objects and local refs]
    S --> A[Designated file bytes and manifest]
    S --> U[Recorded capture gaps]
    G --> P[Compare with disk and history]
    A --> P
    U --> P
    P --> R[Restore selected missing work]
    P --> K[Keep differing edits]
    P --> H[Report missing evidence]
```

Git can change line endings when it stores a text file. If you need the exact bytes of an input or result, you can choose that file for separate storage. Pecia then uses the saved snapshot, commit history, and files still on disk to prepare a recovery plan. Read the plan before applying it. A file that differs from the snapshot may contain someone else's newer work.

The example records the source and input hashes in its own metrics. Researchers still decide which files belong together, whether the inputs are comparable, and which errors matter.

## Install into a sandbox repository

The demo handles setup for you. If you'd like to try a manual snapshot, open a separate, trusted, disposable Git repository with an initial commit. The commands below assume that this sandbox and the `pecia` folder sit side by side. Run them from the sandbox. On Windows, use `python` in place of `python3`.

Run the first command on its own and read the proposed changes before you run the second.

```sh
python3 ../pecia/pecia.py init
python3 ../pecia/pecia.py init --apply
# Edit .pecia/STATE.md and fill GOAL, SCOPE, NEXT, OPEN, and VERIFY.
# Inspect the files below before staging them.
git add .pecia/STATE.md .pecia/REVIEW.md .pecia/policy.json .pecia/bin AGENTS.md CLAUDE.md
git commit -m "Describe the experiment and its open questions"
python3 .pecia/bin/pecia.py check
```

For example, put `- [ ] OBL-2: Explain which predictions changed.` under OPEN. To capture ignored metrics, set `artifacts.include_globs` to `["results/*.json"]` in `.pecia/policy.json` before generating them. Preserve the other fields.

```sh
python3 .pecia/bin/pecia.py snapshot --reason comparison
python3 .pecia/bin/pecia.py recover plan latest
python3 .pecia/bin/pecia.py recover apply latest --dry-run --paths results/metrics.json
```

If the result is still on disk, there may be nothing to restore. The [walkthrough](docs/quickstart.md) shows an actual restore. For other work, stop writers, save independent copies, and check the plan before removing `--dry-run`.

## Known limits

| Risk | What to do |
| --- | --- |
| Missing history | Preserve Git reflogs and compare older snapshots when the sequence of edits is uncertain. |
| Incomplete capture | Check `uncovered` and `never_stored`. Regenerate missing results from verified inputs. |
| Live policy changes | Stop writers before editing policy. Check the next capture. |
| Same-size rewrites | Check the stored bytes. A timed recheck can still miss an edit. |
| Excluded tracked files | Compare the actual captured set with the files you need, even after a complete recovery. |
| Concurrent edits | Stop other writers during recovery. Another write can race the final replacement. |
| Earlier discarded drafts | Inspect and save needed versions before acknowledging a report. |
| Unloaded agent hooks | Check the actual starting folder and guard behavior. A lease alone cannot establish enforcement. |
| Hook repair and stashes | Finish active sessions and check stashes before relaunching. Even a refused launch can attempt repairs. |
| Failed capture records | Keep warnings independently. A record can be missing or omit a path. |
| Local snapshot privacy | Keep the Git directory and snapshot refs private. Avoid mirror pushes. |
| Filesystem constraints | Use a short local path with working locks and links. |

**Snapshots from earlier versions.** Old records can surface drafts from before pecia was installed. If you acknowledge a failed capture with `recover ack`, a later recovery may no longer see the record of that failure. It could then offer an older version of the file. Inspect the available versions and save independent copies before acknowledging a report.

While `launch` or `watch` is running, Pecia checks within a second for selected changes to HEAD, its branch, its reflog, packed refs, and the stash. A change to another branch alone waits for the timer. A revert message containing `This reverts commit` helps identify a history move. Rewriting the message can change that interpretation.

## Explore further

- [User guide](docs/guide.md) covers task state, file selection, storage, and optional agent integration.
- [Limitations](docs/limitations.md) and [troubleshooting](docs/troubleshooting.md) explain missing results, conflicting edits, and guard coverage.
- [Validation](ACCEPTANCE.md) and [source identity](SOURCE-IDENTITY.json) distinguish the local example from historical suite results.

For a bug report, use a small synthetic example, the version, expected behavior, and observed file digests. Remove personal paths and data. Never attach a working Git directory or research workspace.

[MIT license](LICENSE) · [Citation](CITATION.cff) · [Changes](CHANGELOG.md)
