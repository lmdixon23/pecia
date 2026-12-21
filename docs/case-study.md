# What survives an interrupted AI coding session?

Suppose you recover a metrics file after an interruption. You can open it, the JSON is valid, and the accuracy matches the score in your notes. **How would you know if it came from an earlier run?**

Pecia is an experimental Python tool for handing unfinished work from one coding session to the next. This case study follows a small evaluation through two interruptions. In the first, success means getting the result back. In the second, success means leaving the result absent and explaining why.

[Run both cases](quickstart.md) · [Read the assertions](../examples/interrupted_evaluation.py) · [Check the limits](limitations.md)

## One score, two mistakes

A classifier predicts positive whenever a score reaches a threshold. We lower the threshold from 7 to 4 and rerun the classifier on the same six examples. Look at rows 3 and 4 to see where the predictions change.

| Row | Score | Actual | Threshold 7 | Threshold 4 |
| --- | ---: | --- | --- | --- |
| 1 | 1 | Negative | Correct | Correct |
| 2 | 3 | Negative | Correct | Correct |
| **3** | **4** | **Positive** | **Miss** | Correct |
| **4** | **5** | **Negative** | Correct | **False alarm** |
| 5 | 7 | Positive | Correct | Correct |
| 6 | 9 | Positive | Correct | Correct |

Both rules get five of six right. If missing a positive is costly, the change might be useful. If a false alarm triggers expensive manual review, the decision could go the other way. A researcher continuing the evaluation needs to know which rule produced the file.

The example's `score.py` writes the threshold, counts, source digest, and holdout digest into `results/metrics.json`. Git ignores that folder. The researcher explicitly selects the file for capture. Pecia can keep the bytes, while the experiment supplies the information that connects them to a particular run.

## Why Git and a separate byte store?

A commit is a useful checkpoint once a change is ready. An interrupted session might also contain a partially staged edit, an ignored output, and a decision recorded only in a task file. The researcher may want to keep all three without changing what is staged for the next commit.

- **Code and context.** A temporary Git index lets Pecia prepare a snapshot separately from the user's staging area. Local Git references retain the snapshots. The task record can travel with the code.
- **Exact outputs.** Git can normalize text or apply filters. A separate manifest maps designated files to stored content by digest. This costs disk space and requires the user to choose files in advance.
- **Decisions per path.** Recovery compares the snapshot, the committed base, current files, and available history. A file that differs might be someone's newer work. The plan shows what Pecia can restore and what needs attention.

## Case 1. Restore the result and keep the next writer's edit

The demo captures the new scoring rule, its output, a provisional note, and an unresolved task. It removes the source, output, and task file, then simulates a second writer editing the note.

The request deliberately includes the note. Excluding it would make the example easier but would tell us nothing about how recovery treats conflicting edits.

| Path | First recovery request | What the assertions check |
| --- | --- | --- |
| `score.py` | Selected, missing | Restored source equals the edit using threshold 4. |
| `results/metrics.json` | Selected, missing | Recovered bytes equal the captured bytes and their SHA-256 matches. |
| `notes.md` | Selected, changed | The newer note still asks the researcher to inspect row 4. |
| `.pecia/STATE.md` | Outside the selection | It stays absent until requested separately. The question about changed predictions stays open. |

The dry run must leave those files alone. After recovery, the holdout and Git commit must still match the originals, and the result must still be untracked. The [walkthrough](quickstart.md#expected-output) shows the exact output.

## Case 2. When restoring a file would be a mistake

An earlier implementation accepted a list where the artifact policy expected an object. It stored the first result, captured zero artifacts on the second attempt, and returned success. After the newer result disappeared, recovery restored the first file and reported `complete`.

Correcting the policy later cannot reconstruct the missing bytes. Recovery needs evidence that there was a later attempt and that it failed to capture this path.

First, the demo saves the metrics at threshold 7. It deletes that file, recovers it, and compares the restored bytes with the original. That gives us a concrete reason to believe the older result is recoverable.

Next, the demo generates a different result at threshold 4. It deliberately puts a list in the policy's `artifacts` field, where Pecia expects an object. It checks that the failed snapshot names the affected path. Then it removes the new result, repairs the policy, and asks Pecia to recover the latest work.

**Three independent checks matter here.** A failure elsewhere could explain an incomplete report. A warning could coexist with a stale file. The demo therefore checks the status, the path, and the disk.

| Evidence | Required observation |
| --- | --- |
| Status | Apply returns 1 and reports `incomplete`. |
| Path | Both plan and apply name `results/metrics.json` in `never_stored`. |
| Disk | The result stays missing even though the demo successfully restored the older copy before the policy error. |

We know what the missing file would have contained because the demo computed its hash before deleting it. That hash matches the file restored in Case 1. The available older file has a different hash. The outer demonstration succeeds only when both cases meet their assertions. The researcher can now regenerate the missing file from verified inputs before interpreting the score.

## What this establishes

The byte comparison establishes equality with the file captured in this exercise. It cannot tell us whether a researcher chose the right holdout, specified the right error costs, or recorded the right inputs. Those judgments remain open even after a perfect restore.

The [regression tests](../tests/test_p1_rp02_regressions.py) cover a list, null, and a string in place of the required policy object, with both a minimal repair and restoration of the committed policy. In the wider development run, 89 of 100 added tests failed before their repairs and 11 passed as controls. All 100 passed together afterward. Some tests checked prerequisites or internal records. In the two examples above, you can also see what happened to the files a researcher would use.

The example takes snapshots manually and makes the edits one at a time. It does not measure how live agents behave. An acknowledgment can remove the evidence of a failed capture. An older draft might then become eligible for recovery. The example stops before acknowledgment, so it cannot settle that question. Missing Git history, concurrent edits, and incomplete hook coverage also remain concerns.

[Validation and platform scope](../ACCEPTANCE.md) · [Troubleshooting](troubleshooting.md) · [Back to Pecia](../README.md)
