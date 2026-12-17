#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/advance_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-advance-replay/controls.py
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE = "src/node115-spot-scalar-conversions"
# indexed.rs includes ../../node115-u64-key-hash/lib.rs through #[path].
COPIED = (CRATE, "src/node115-u64-key-hash", "research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv")
TESTS = ["advance_matches_machine_replay", "perturbed_rows_are_rejected"]

CONTROLS = [
    ("non-normal minute quotients converted directly", "src/lib.rs",
     "let whole = if minutes.is_normal() {", "let whole = if !minutes.is_nan() {"),
    ("minutes rounded instead of truncated", "src/lib.rs", "        minutes as u64\n", "        minutes.round() as u64\n"),
    ("limit without the extra minute", "src/lib.rs",
     "whole.saturating_mul(2).saturating_add(1)", "whole.saturating_mul(2).saturating_add(0)"),
    ("count equal to the limit signals", "src/lib.rs", "if reached || count > limit {", "if reached || count >= limit {"),
    ("reached requires a strict excess", "src/lib.rs", "let reached = word(48) >= word(8);", "let reached = word(48) > word(8);"),
    ("count wraps", "src/lib.rs", "let count = word(64).saturating_add(1);", "let count = word(64).wrapping_add(1);"),
    ("seconds divided by 61", "src/lib.rs", "f64::from_bits(word(16)) / 60.0", "f64::from_bits(word(16)) / 61.0"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "advance_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="advance-controls.", dir=work) as tmp:
        tmp = pathlib.Path(tmp)
        for rel in COPIED:
            source, copy = ROOT / rel, tmp / rel
            copy.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, copy, ignore=shutil.ignore_patterns("target"))
            else:
                shutil.copy2(source, copy)
        crate, target = tmp / CRATE, tmp / "target"
        code, passed, failed = run(crate, target)
        ok = code == 0 and not failed and passed == TESTS
        bad += not ok
        print(f"unmodified: exit {code}, passed {passed}, failed {failed}")
        for name, rel, old, new in CONTROLS:
            path = crate / rel
            text = path.read_text()
            if text.count(old) != 1:
                print(f"control {name}: pattern not found once in {rel}")
                bad += 1
                continue
            path.write_text(text.replace(old, new))
            code, passed, failed = run(crate, target)
            path.write_text(text)
            rejected = code != 0 and bool(failed)
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
