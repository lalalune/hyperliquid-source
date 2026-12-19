#!/usr/bin/env python3
"""Model mutation controls: each edit of src/clearinghouse/src/oracle_write.rs must fail the replay.

The non-finite guard in clamp_mark is not mutated: a non-finite ratio needs a zero previous
price, and both the guarded and the unguarded form then store 1 (an equivalent mutant).
Every mutant is applied to a copy of the source, the test `oracle_write_115` is run offline, and
the original file is restored. Cargo output goes to work/target-oracle-write (gitignored).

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
    ("band upper bound strict", "!(factor < ratio)", "!(factor <= ratio)"),
    ("band lower bound dropped", "&& !(ratio < 1.0 / factor)", ""),
    ("no-clamp limit 0.01", "NO_CLAMP_LIMIT >= delta.abs()", "CLAMP >= delta.abs()"),
    ("lower clamp doubled", "CLAMP.min((-CLAMP).max(delta))", "CLAMP.min((-2.0 * CLAMP).max(delta))"),
    ("floor of one dropped", "Some(px.max(1))", "Some(px)"),
    ("clamp on every kind", "let stored = if kind == 1 {", "let stored = if kind < 3 {"),
    ("far stores the new price", "                slot.time = update.time;\n                continue;\n            }\n            meta_check",
     "                slot.px = new;\n                slot.time = update.time;\n                continue;\n            }\n            meta_check"),
    ("exempt set ignored", "let skip_band = exempt.as_ref().is_some_and(|set| set.contains(&asset));",
     "let skip_band = false && exempt.is_some();"),
    ("held entries written", "                if held.contains(&(kind, asset)) {", "                if held.contains(&(kind, asset)) && false {"),
    ("override skip on all kinds", "if kind == 1 && update.mark_override", "if update.mark_override"),
    ("override meta checked before write", "        rows[index][1].px = px;\n        rows[index][1].time = update.time;\n        meta_check(meta, asset)?;",
     "        meta_check(meta, asset)?;\n        rows[index][1].px = px;\n        rows[index][1].time = update.time;"),
    ("window ignores pending messages", "if update.pending_messages + notes.len() == 0 {", "if notes.is_empty() {"),
    ("window first overwritten", "        if window.first[0] == 0 {\n            window.first = update.time;\n        }",
     "        window.first = update.time;"),
    ("display id offset", "(asset + 100_000) as u32", "(asset + 10_000) as u32"),
    ("scale index", "Ok(POW10[(6 - sz) as usize])", "Ok(POW10[sz as usize])"),
]


def run_test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target-oracle-write"))
    proc = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--quiet", "--manifest-path",
         str(ROOT / "src" / "clearinghouse" / "Cargo.toml"), "--test", "oracle_write_115"],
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
