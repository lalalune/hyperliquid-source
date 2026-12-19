#!/usr/bin/env python3
"""Model mutation controls: each edit of roll_daily in src/clearinghouse/src/oracle_write.rs must fail the replay.

Every mutant is applied to a copy of the source, the test `oracle_daily_roll_115` is run offline, and
the original file is restored. Cargo output goes to work/target (gitignored).

    python3 model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "src" / "clearinghouse" / "src" / "oracle_write.rs"
MUTANTS = [
    ("day test non-strict", "    if last_day >= today {", "    if last_day > today {"),
    ("day test unsigned", "    if last_day >= today {", "    if last_day as u32 >= today as u32 {"),
    ("slot 2 not rolled", "    for slot in dexes.iter_mut().flatten().flatten() {",
     "    for slot in dexes.iter_mut().flatten().flat_map(|r| r.iter_mut().take(2)) {"),
    ("first dex only", "    for slot in dexes.iter_mut().flatten().flatten() {",
     "    for slot in dexes.iter_mut().take(1).flatten().flatten() {"),
    ("stamp refreshed", "        slot.daily_px = slot.px;\n    }\n    true",
     "        slot.daily_px = slot.px;\n        slot.time = [0; 3];\n    }\n    true"),
]


def run_test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    proc = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--quiet", "--manifest-path",
         str(ROOT / "src" / "clearinghouse" / "Cargo.toml"), "--test", "oracle_daily_roll_115"],
        cwd=ROOT, env=env, capture_output=True, text=True)
    return proc.returncode


def main():
    original = SOURCE.read_text()
    if run_test() != 0:
        print("baseline: FAIL")
        return 1
    print("baseline: pass")
    missed = 0
    try:
        for label, old, new in MUTANTS:
            if original.count(old) != 1:
                print("mutant %-38s pattern found %d times" % (label, original.count(old)))
                missed += 1
                continue
            SOURCE.write_text(original.replace(old, new))
            failed = run_test() != 0
            print("mutant %-38s %s" % (label, "fails the replay" if failed else "NOT DETECTED"))
            missed += not failed
    finally:
        SOURCE.write_text(original)
    print("model mutants: %d of %d detected" % (len(MUTANTS) - missed, len(MUTANTS)))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
