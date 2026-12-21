"""Run two local recovery experiments. No agent, account, or existing repo needed."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / "pecia.py"
ART = "results/metrics.json"
SOURCE = "score.py"
STATE = ".pecia/STATE.md"
NOTES = "notes.md"
DATA = b"score,label\n1,0\n3,0\n4,1\n5,0\n7,1\n9,1\n"
BASE = b"""import csv, hashlib, json
from pathlib import Path

threshold = 7
data = Path("holdout.csv").read_bytes()
rows = list(csv.DictReader(data.decode("ascii").splitlines()))
hits = sum((int(row["score"]) >= threshold) == bool(int(row["label"])) for row in rows)
record = {"threshold": threshold, "correct": hits, "n": len(rows),
          "holdout_sha256": hashlib.sha256(data).hexdigest(),
          "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
Path("results").mkdir(exist_ok=True)
Path("results/metrics.json").write_bytes((json.dumps(record, sort_keys=True) + "\\n").encode("ascii"))
"""
EDIT = BASE.replace(b"threshold = 7", b"threshold = 4")
PENDING = b"""# Project State

## GOAL
- Compare decision thresholds on the fixed synthetic holdout.

## SCOPE
- score.py
- holdout.csv
- notes.md
- results/**

## NEXT
- Check the false positives before interpreting the accuracy.

## DONE
- Recorded the baseline.

## DECISIONS
- Use the same six examples for both runs.

## REJECTED
- Changing the holdout would confound the comparison.

## OPEN
- [ ] OBL-2: Explain which predictions changed.

## VERIFY
- Command: python score.py
"""
NEWER = b"Keep this newer note: inspect row 4 before drawing conclusions.\n"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def names(report, key):
    return {item["path"] for item in report[key]}


def run(folder, env, *cmd, codes=(0,)):
    result = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, timeout=60)
    if result.returncode not in codes:
        detail = (result.stderr or result.stdout).decode("utf-8", "replace")[-1200:]
        raise RuntimeError(f"{cmd[0]} exited {result.returncode}: {detail}")
    return result.returncode, result.stdout


def isolated_env(root, git):
    # Do not forward GIT_DIR, an external worktree/index, global hooks, agent
    # settings, or login variables into the throwaway experiment.
    keep = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "LANG", "LC_ALL"}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    tools = [str(Path(git).parent), str(Path(sys.executable).parent)]
    if os.name == "nt":
        tools.append(str(Path(os.environ["SystemRoot"]) / "System32"))
    else:
        tools += ["/usr/bin", "/bin"]
    empty = root / "empty"
    empty.mkdir()
    config = root / "gitconfig"
    config.write_bytes(b"")
    env.update(PATH=os.pathsep.join(tools), HOME=str(root), USERPROFILE=str(root),
               XDG_CONFIG_HOME=str(empty), GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=str(config), GIT_TEMPLATE_DIR=str(empty),
               GIT_ALLOW_PROTOCOL="file", GIT_TERMINAL_PROMPT="0",
               TMPDIR=str(root), TEMP=str(root), TMP=str(root), PYTHONDONTWRITEBYTECODE="1")
    return env


class Trial:
    def __init__(self, root, name, env, git):
        self.repo = root / name
        self.repo.mkdir()
        self.env = env
        self.git = git
        self.script = SCRIPT
        self.call(git, "init", "-q", ".")
        for key, value in (("user.name", "Pecia Demo"), ("user.email", "demo@example.invalid"),
                           ("core.autocrlf", "false"), ("commit.gpgsign", "false")):
            self.call(git, "config", "--local", key, value)
        for path, content in ((SOURCE, BASE), ("holdout.csv", DATA), (NOTES, b"Baseline\n"),
                              (".gitignore", b"results/\n")):
            (self.repo / path).write_bytes(content)
        self.commit("Set aside a fixed holdout")
        self.pecia("init")
        require(not (self.repo / ".pecia").exists(), "Preview unexpectedly wrote the kit")
        self.pecia("init", "--apply")
        self.script = self.repo / ".pecia/bin/pecia.py"
        require(self.script.read_bytes() == SCRIPT.read_bytes(), "Installed script differs")
        self.policy = self.repo / ".pecia/policy.json"
        policy = json.loads(self.policy.read_bytes())
        policy["artifacts"]["include_globs"] = [ART]
        self.good = (json.dumps(policy, indent=2) + "\n").encode("utf-8")
        self.policy.write_bytes(self.good)
        (self.repo / STATE).write_bytes(PENDING.replace(b"Explain which predictions changed.",
                                                        b"Run the comparison."))
        self.commit("Describe the pending experiment and select the ignored output")
        self.call(git, "check-ignore", "-q", ART)
        self.head = self.call(git, "rev-parse", "HEAD")[1]

    def call(self, *cmd, codes=(0,)):
        return run(self.repo, self.env, *cmd, codes=codes)

    def commit(self, subject):
        self.call(self.git, "add", "-A")
        self.call(self.git, "commit", "-qm", subject)

    def pecia(self, *args, codes=(0,)):
        return self.call(sys.executable, "-I", "-B", str(self.script), *args, codes=codes)

    def report(self, *args, rc=0):
        _, out = self.pecia(*args, "--json", codes=(rc,))
        return json.loads(out)

    def score(self, source):
        (self.repo / SOURCE).write_bytes(source)
        self.call(sys.executable, "-I", "-B", SOURCE)
        raw = (self.repo / ART).read_bytes()
        record = json.loads(raw)
        expected_threshold = 7 if source == BASE else 4
        require(record["threshold"] == expected_threshold, "Wrong decision rule")
        errors = [i for i, (score, actual) in enumerate(
            ((1, 0), (3, 0), (4, 1), (5, 0), (7, 1), (9, 1)), 1)
            if (score >= record["threshold"]) != actual]
        require(errors == ([3] if source == BASE else [4]), "Unexpected error profile")
        require(record["source_sha256"] == digest(source) and
                record["holdout_sha256"] == digest(DATA), "Result belongs to a different input")
        require(record["correct"] == 5 and record["n"] == 6, "Unexpected synthetic score")
        return raw

    def check_head(self):
        require(self.head == self.call(self.git, "rev-parse", "HEAD")[1], "HEAD moved")
        require((self.repo / "holdout.csv").read_bytes() == DATA, "Holdout changed")
        require(not self.call(self.git, "ls-files", "--", ART)[1], "Result entered the Git index")


def recover(trial):
    repo = trial.repo
    baseline = trial.score(BASE)
    expected = trial.score(EDIT)
    require(expected != baseline, "Both runs produced the same bytes")
    (repo / STATE).write_bytes(PENDING)
    (repo / NOTES).write_bytes(b"Provisional note from the interrupted session.\n")
    snap = trial.report("snapshot", "--reason", "comparison", "--force")
    require(snap["created"] and snap["artifacts"] == 1 and not snap["uncovered"], "Capture gap")
    # Lose only the demo edits. A second writer has already changed notes.md.
    for name in (ART, SOURCE, STATE):
        (repo / name).unlink()
    (repo / NOTES).write_bytes(NEWER)
    plan = trial.report("recover", "plan", "latest")
    require({ART, SOURCE, STATE} <= names(plan, "missing"), "Expected three missing files")
    require(NOTES in names(plan, "differs"), "Newer note was not detected")
    pick = ["recover", "apply", "latest", "--paths", ART, SOURCE, NOTES]
    dry = trial.report(*pick, "--dry-run")
    require(set(dry["restored"]) == {ART, SOURCE} and
            all(not (repo / p).exists() for p in (ART, SOURCE, STATE)) and
            (repo / NOTES).read_bytes() == NEWER, "Dry run changed work or misreported selection")
    applied = trial.report(*pick)
    require(set(applied["restored"]) == {ART, SOURCE} and applied["complete"] and
            NOTES in applied["left_untouched_differs"] and not (repo / STATE).exists(),
            "Selective recovery did not honor its scope")
    require((repo / SOURCE).read_bytes() == EDIT, "Source mismatch")
    restored = (repo / ART).read_bytes()
    require(restored == expected and digest(restored) == digest(expected), "Artifact mismatch")
    state = trial.report("recover", "apply", "latest", "--paths", STATE)
    require(state["restored"] == [STATE] and (repo / STATE).read_bytes() == PENDING,
            "Open task was not recovered")
    require((repo / NOTES).read_bytes() == NEWER, "Conflicting note changed")
    trial.check_head()
    return dict(baseline=digest(baseline), captured=digest(expected), restored=digest(restored),
                holdout=digest(DATA), source=digest(EDIT), open_task="OBL-2", newer_note=digest(NEWER),
                selective_restore=sorted(applied["restored"]), result=applied["result"],
                newer_preserved=applied["left_untouched_differs"], state_restored=state["restored"],
                missing=sorted(names(plan, "missing")))


def gap(trial):
    repo = trial.repo
    old = trial.score(BASE)
    first = trial.report("snapshot", "--reason", "baseline", "--force")
    require(first["artifacts"] == 1, "Missing baseline artifact")

    # Prove the baseline can be recovered before we simulate a failed capture.
    (repo / ART).unlink()
    baseline = trial.report("recover", "apply", "latest", "--paths", ART)
    restored_old = (repo / ART).read_bytes()
    require(baseline["restored"] == [ART] and restored_old == old,
            "The baseline result did not survive a round trip")

    lost = trial.score(EDIT)
    require(old != lost, "No distinct later result")
    broken = json.loads(trial.good)
    broken["artifacts"] = [ART]  # A list where the policy requires an object.
    trial.policy.write_bytes((json.dumps(broken) + "\n").encode("utf-8"))
    failed = trial.report("snapshot", "--reason", "interrupted", "--force", rc=1)
    require(failed["artifacts"] == 0 and ART in names(failed, "uncovered"),
            "Capture did not identify the affected result")
    (repo / ART).unlink()
    repaired = json.loads(trial.good)
    repaired["artifacts"] = {"include_globs": [ART]}
    trial.policy.write_bytes((json.dumps(repaired, indent=2) + "\n").encode("utf-8"))
    plan = trial.report("recover", "plan", "latest", rc=1)
    require(ART in names(plan, "never_stored"), "Plan failed to name missing evidence")
    result = trial.report("recover", "apply", "latest", rc=1)
    require(result["result"] == "incomplete" and result["complete"] is False and
            ART in names(result, "never_stored") and not (repo / ART).exists(),
            "Stale result was restored or missing evidence was not reported")
    trial.check_head()
    return dict(available_older=digest(restored_old), never_captured=digest(lost),
                result=result["result"], snapshot_exit=1, plan_exit=1, apply_exit=1,
                withheld=ART, file_exists=False)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--json", action="store_true", help="Print a machine-readable result")
    options = args.parse_args()
    git = shutil.which("git")
    require(git is not None, "Install Git and put it on PATH")
    git = str(Path(git).absolute())
    with tempfile.TemporaryDirectory(prefix="pecia-") as tmp:
        root = Path(tmp).resolve()
        env = isolated_env(root, git)
        success = recover(Trial(root, "resume", env, git))
        missing = gap(Trial(root, "gap", env, git))
        require(success["captured"] == missing["never_captured"] and
                success["baseline"] == missing["available_older"], "Fixtures diverged")

    # Report success only after both temporary repositories have been removed.
    if options.json:
        print(json.dumps({"program": digest(SCRIPT.read_bytes()), "recovery": success,
                          "incomplete_capture": missing}, indent=2, sort_keys=True))
    else:
        print("Two thresholds, one holdout. Both score 5/6, on different mistakes.")
        print("Plan       " + ", ".join(success["missing"]) + " missing")
        print("Restored   " + ", ".join(success["selective_restore"]))
        print("Preserved  " + ", ".join(success["newer_preserved"]) + " (newer edit)")
        print("Captured   " + success["captured"])
        print("Read back  " + success["restored"])
        print("Handoff    " + success["open_task"] + " remains open. Explain which predictions changed.")
        print("Second run " + missing["result"].upper() + ". Latest result never stored. Older copy withheld.")
        print("PASS       Both recovery outcomes matched the assertions.")


if __name__ == "__main__":
    main()
