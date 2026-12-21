# Recover an interrupted evaluation in 90 seconds

You can follow the example here without running anything. The [six rows in the case study](case-study.md#one-score-two-mistakes) and the [recorded output](#expected-output) give you everything you need to compare the two results.

## Run the example

Use the current [main branch](https://github.com/lmdixon23/pecia/tree/main). The November prerelease predates this demo. You'll need Python 3.10 or later and Git 2.27 or later on your PATH. To get the source, use the following commands, or select **Code → Download ZIP** on GitHub and extract the archive.

```sh
git clone https://github.com/lmdixon23/pecia.git
cd pecia
```

Open a terminal in the folder that contains `pecia.py` and `examples/`. Run the command for your platform once.

**Windows**

```powershell
python examples/interrupted_evaluation.py
```

**macOS and Linux**

```sh
python3 examples/interrupted_evaluation.py
```

The script creates two temporary Git repositories, uses a fictional author for its commits, and checks that it installed the same copy of Pecia in each one. It removes the repositories when it exits. It needs no AI account or agent hooks. The 90 seconds in the title is a guide to reading the results. Execution time varies, and each command the script starts has a 60-second timeout.

## What to look for

1. **Start with the two mistakes.** The classifier predicts positive for scores at or above the threshold. Lowering the threshold from 7 to 4 catches a positive on row 3 and creates a false alarm on row 4. Both versions score 5/6.
2. **Read the plan.** The script removes three files it created and simulates someone editing `notes.md`. It requests the source, metrics, and note. The dry run must leave all four paths as they are.
3. **Compare the files.** The `Restored` line names the source and metrics. The `Preserved` line tells you that the newer note survived. Compare the two long hashes to check the metrics. A separate request brings back the task file with the research question still open.
4. **Check what stayed missing.** In the second repository, a policy error prevented the latest result from being saved. The demo already recovered the older result once and checked its contents, but that file belongs to the previous threshold. Pecia should identify the gap and leave the file missing. You can then rerun the evaluation with verified inputs.

## Expected output

```text
Two thresholds, one holdout. Both score 5/6, on different mistakes.
Plan       .pecia/STATE.md, results/metrics.json, score.py missing
Restored   results/metrics.json, score.py
Preserved  notes.md (newer edit)
Captured   4eb6c0559296a064204144f6d177487c0619a000724d16e7efe00ff3ed9daec3
Read back  4eb6c0559296a064204144f6d177487c0619a000724d16e7efe00ff3ed9daec3
Handoff    OBL-2 remains open. Explain which predictions changed.
Second run INCOMPLETE. Latest result never stored. Older copy withheld.
PASS       Both recovery outcomes matched the assertions.
```

A successful run ends with `PASS` and exit status 0. The script prints the summary after checking both outcomes and cleaning up the temporary repositories. Inside the second experiment, the snapshot, plan, and apply commands each return 1 to signal that something needs attention. The script checks which file they name and whether it exists afterward. A crash, a wrong hash, an unexpected status, or a stale result on disk causes the demo to fail.

For a machine-readable result, add `--json` to the command you used above. This starts a new run. Compare it with the [recorded Windows run](demo-result.json). The `recovery.captured` and `recovery.restored` hashes should match. The `incomplete_capture.available_older` hash should be different. [See how to interpret the other fields](../ACCEPTANCE.md#read-the-evidence).

## Commands behind the first recovery

The script runs these steps for you in the first temporary repository, using Python isolation flags. They are shown here so you can follow the sequence. The temporary paths disappear when the script finishes.

```sh
python3 .pecia/bin/pecia.py snapshot --reason comparison --force --json
# The demo now simulates loss and writes a newer note.
python3 .pecia/bin/pecia.py recover plan latest --json
python3 .pecia/bin/pecia.py recover apply latest --paths results/metrics.json score.py notes.md --dry-run --json
python3 .pecia/bin/pecia.py recover apply latest --paths results/metrics.json score.py notes.md --json
python3 .pecia/bin/pecia.py recover apply latest --paths .pecia/STATE.md --json
```

Read [the case study](case-study.md) to see why the two errors might lead to different research decisions. If the demo stops, see [troubleshooting](troubleshooting.md). [Return to Pecia](../README.md).
