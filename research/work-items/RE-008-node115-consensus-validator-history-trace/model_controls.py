#!/usr/bin/env python3
"""Corrupt the Rust model, one edit at a time, and require the replay of trace.tsv to fail.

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
EVENT, EXECUTION, COMMIT = (CRATE / "src/voting" / name for name in ("event.rs", "execution_state.rs", "commit_step.rs"))
EDITS = (
    ("31_rows_stay", EXECUTION, "HISTORY_ROWS: usize = 30;", "HISTORY_ROWS: usize = 31;"),
    ("last_row_of_a_round_stays", EXECUTION, "rows.entry(*round).or_insert_with(|| row.clone());", "rows.insert(*round, row.clone());"),
    ("jail_lookup_without_lag", EXECUTION, "let query = query_round(self.jailed_base, round);", "let query = round;"),
    ("lower_execution_round_taken", EXECUTION, "self.stakes.execution.max(state.round)", "state.round"),
    ("released_validators_do_not_join", EXECUTION, "&*self.jailed_at(old)? - self.jailed_at(new)?", "&*self.jailed_at(new)? - self.jailed_at(new)?"),
    ("staked_validators_do_not_join", EXECUTION, ".filter(|key| !before.stakes.contains(key))", ".filter(|key| !before.stakes.contains(key) && false)"),
    ("batches_not_sorted_again", EXECUTION, "            self.reclassify_batches();\n", ""),
    ("second_map_not_cleaned", EXECUTION, "            self.retain_carried_second_map();\n", ""),
    ("heartbeat_within_ten_rounds", EXECUTION, "last / 10 == round / 10", "last == round"),
    ("heartbeat_without_stake", EXECUTION, "} else if !staked() {", "} else if !staked() && false {"),
    ("heartbeat_lag", EXECUTION, "HEARTBEAT_LAG: u64 = 1_000;", "HEARTBEAT_LAG: u64 = 1_001;"),
    ("joined_at_the_committed_round", COMMIT, "(*address, round_state.round)", "(*address, self.committed_round)"),
    ("execution_state_sweeps", EVENT, "                    swept: None,\n", "                    swept: prune_if_due(book, &mut self.last_sweep, clock),\n"),
)

def replay(target):
    env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0")
    run = subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "4", "--test", "event_trace",
                          "target_validator_history_trace_matches"], cwd=CRATE, env=env, text=True, capture_output=True)
    text = run.stdout + run.stderr
    if run.returncode == 0:
        return "pass"
    if "error: could not compile" in text or "test result: FAILED" not in text:
        raise SystemExit(text[-3000:])
    found = re.search(r"failed: event (\d+ \S+ \S+ \S+).*: (\w+)$", text, re.M)
    return f"{found[1]}: {found[2]}" if found else "FAILED"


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
            print(f"{name}: not detected")
    text = "edit\tfirst_failure\n" + "".join("\t".join(row) + "\n" for row in rows)
    out = HERE / "model-controls.tsv"
    if "--write" in sys.argv:
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    print("OK" if out.read_text(encoding="utf-8") == text and text.count("\tpass") == 1 else "MISMATCH")


if __name__ == "__main__":
    main()
