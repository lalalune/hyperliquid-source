#!/usr/bin/env python3
"""Corrupt the Rust vote collection, one edit at a time, and require the trace replay to fail.

Edits the working tree and restores it. The first run, without an edit, must pass.
Usage: model_controls.py CARGO_TARGET_DIR [--write]
"""
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATE = HERE.parents[2] / "src/node115-consensus"
TRACKER, VOTING = CRATE / "src/voting/vote_tracker.rs", CRATE / "src/voting.rs"
EDITS = (
    ("retention", TRACKER, "RETENTION: u64 = 95;", "RETENTION: u64 = 94;"),
    ("limit", TRACKER, "OPEN_VOTES: usize = 0x897;", "OPEN_VOTES: usize = 0x898;"),
    ("floor_strict", TRACKER, "round < floor)", "round <= floor)"),
    ("floor_falls", TRACKER, "self.floor.max(Some(floor))", "Some(floor)"),
    ("no_prune", TRACKER, "self.rounds = self.rounds.split_off(&floor);", ""),
    ("conflict", TRACKER, "|decided| decided != item)", "|_| false)"),
    ("second_qc", TRACKER, "entry.decided.is_some() || votes", "votes"),
    ("decision", TRACKER, "entry.decided = Some(item);", ""),
    ("count_strict", TRACKER, "as f64 > count_fraction", "as f64 >= count_fraction"),
    ("zero_fraction", TRACKER, "count_fraction == 0.0\n            || ", ""),
    ("one_map", TRACKER, "&mut votes.validators", "&mut votes.stakers"),
    ("staker_gate", TRACKER, "if stakes.stakes.contains(&voter) {", "if true {"),
    ("limit_counts_decided", TRACKER, "decided != Some(**item)", "decided.is_none() || item.parent_round < u64::MAX"),
    ("limit_known_item", TRACKER, "!known.is_some_and(|votes| votes.items.contains_key(&item))\n            && ", ""),
    ("ring_rows", TRACKER, "RING_ROWS: usize = 64;", "RING_ROWS: usize = 81;"),
    ("last_voted", VOTING, "recent || vote.round >= rounds.last_voted_round", "vote.round >= rounds.last_voted_round"),
    ("qc_parent", VOTING, "f38: vote.parent_round,", "f38: vote.validator_set_round,"),
    ("qc_time", VOTING, "self.qc_times.insert(vote.round, rounds.clock);", ""),
)


def replay(target):
    env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0")
    run = subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "4", "--test", "vote_tracker_trace",
                          "target_vote_trace_matches"], cwd=CRATE, env=env, text=True, capture_output=True)
    text = run.stdout + run.stderr
    if run.returncode == 0:
        return "pass"
    if "error: could not compile" in text or "test result: FAILED" not in text:
        raise SystemExit(text[-3000:])
    found = re.search(r"^(?:assertion `[^`]*` failed: )?([A-Z]\d+(?:: [\w ]+)?)$", text, re.M)
    return found[1] if found else "FAILED"


def main():
    target = str(Path(sys.argv[1]).resolve())
    rows = [("baseline", replay(target))]
    if rows[0][1] != "pass":
        raise SystemExit("the unmodified model fails")
    for name, path, old, new in EDITS:
        source = path.read_text(encoding="utf-8")
        if source.count(old) != 1:
            raise SystemExit(f"{name}: {source.count(old)} matches")
        try:
            path.write_text(source.replace(old, new), encoding="utf-8")
            rows.append((name, replay(target)))
        finally:
            path.write_text(source, encoding="utf-8")
        if rows[-1][1] == "pass":
            raise SystemExit(f"{name}: not detected")
    text = "edit\tfirst_failure\n" + "".join("\t".join(row) + "\n" for row in rows)
    out = HERE / "model-controls.tsv"
    if "--write" in sys.argv:
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    print("OK" if out.read_text(encoding="utf-8") == text else "MISMATCH")


if __name__ == "__main__":
    main()
