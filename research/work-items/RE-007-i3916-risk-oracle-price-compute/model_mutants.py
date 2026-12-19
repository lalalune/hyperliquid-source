#!/usr/bin/env python3
"""Model mutation controls: each edit of src/clearinghouse/src/oracle_compute.rs must fail the
vector replay `every_vector_matches_115` (the unit test `premium_edges` is not counted).

Every mutant is applied to a copy of the source, the replay is run offline, and the original
file is restored. Cargo output goes to work/target-oracle-compute (gitignored).

    python3 model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "src" / "clearinghouse" / "src" / "oracle_compute.rs"
MUTANTS = [
    ("override mode sentinel 2", "mode: if self.mode == 3 {", "mode: if self.mode == 2 {"),
    ("override byte sentinel 3", "byte_a: if self.byte_a == 2 {", "byte_a: if self.byte_a == 3 {"),
    ("override word ignored", "word: self.word.unwrap_or(default.word)", "word: default.word"),
    ("mode 1 takes the median", "        1 => false,", "        1 => true,"),
    ("window test strict", "if p.window > p.samples as f64", "if p.window >= p.samples as f64"),
    ("den limit inclusive", "1e-15 > p.den.abs()", "1e-15 >= p.den.abs()"),
    ("premium not clamped below", "let r = if -1.0 > ratio { -1.0 } else { ratio };", "let r = ratio;"),
    ("offset sign", "let q = -r / d;", "let q = r / d;"),
    ("limit 0.5 inclusive", "if q.abs() >= 0.5 {", "if q.abs() > 0.5 {"),
    ("floor of one dropped", "Some((y as u64).max(1))", "Some(y as u64)"),
    ("round truncates", "let y = ((q + 1.0) * book as f64).round();", "let y = ((q + 1.0) * book as f64).trunc();"),
    ("scaling on every kind", "if input.kind == 0 {", "if input.kind < 3 {"),
    ("meta check skipped", "if input.asset / 10_000 != input.meta_dex || index >= input.meta_len as u64 {",
     "if false {"),
    ("zero extra pushed", "if input.extra != 0 {", "if true {"),
    ("asset 135 not skipped", "input.asset != 135 && ", ""),
    ("median fallback dropped", "            0 => book,\n", "            0 => 0,\n"),
    ("even median upper", "((v[n / 2 - 1] as u128 + v[n / 2] as u128) / 2) as u64", "v[n / 2]"),
    ("book bound before mode", "    let median = match input.config.mode {",
     "    if input.asset % 10_000 >= input.books_len as u64 {\n        return Err(ComputePanic::PerpMeta);\n    }\n    let median = match input.config.mode {"),
]


def run_test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target-oracle-compute"))
    proc = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--quiet", "--manifest-path",
         str(ROOT / "src" / "clearinghouse" / "Cargo.toml"), "--test", "oracle_compute_115",
         "every_vector_matches_115"],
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
                print("mutant %-28s pattern found %d times" % (label, original.count(old)))
                missed += 1
                continue
            SOURCE.write_text(original.replace(old, new))
            failed = run_test() != 0
            print("mutant %-28s %s" % (label, "fails the replay" if failed else "NOT DETECTED"))
            missed += not failed
    finally:
        SOURCE.write_text(original)
    print("model mutants: %d of %d detected" % (len(MUTANTS) - missed, len(MUTANTS)))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
