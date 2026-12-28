#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/event_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-event-replay/controls.py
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
TESTS = ["batch_clock_matches_machine_replay", "converted_route_removes_like_machine_replay",
         "corrupted_expectations_are_rejected", "event_quantities_match_machine_replay"]

CONTROLS = [
    ("tag 200 mask indexed by five bits", "src/lib.rs",
     "(0x07fc_02f9u64 >> (word & 63))", "(0x07fc_02f9u64 >> (word & 31))"),
    ("tag 200 sign test dropped", "src/lib.rs",
     "200 if word >> 63 == 0 || (0x07fc_02f9u64", "200 if (0x07fc_02f9u64"),
    ("tag 418 routed like any other tag", "src/lib.rs", "            418 => {", "            419 => {"),
    ("equal totals rejected", "src/lib.rs",
     "if amount == 0 || amount > fixed {", "if amount == 0 || amount >= fixed {"),
    ("row sums wrap", "src/lib.rs",
     "amount = amount.saturating_add(read(row, 608));", "amount = amount.wrapping_add(read(row, 608));"),
    ("row key mismatch ignored", "src/lib.rs",
     "if row[600..608] != first[600..608] {", "if row[600..608] != row[600..608] {"),
    ("destination stores wrap", "src/lib.rs",
     "let next = read(value, offset).saturating_add(delta);", "let next = read(value, offset).wrapping_add(delta);"),
    ("clock rounds nanoseconds", "src/indexed.rs",
     "i64::from(nanos / 1_000_000)", "i64::from(nanos.saturating_add(500_000) / 1_000_000)"),
    ("clock reads signed seconds", "src/indexed.rs",
     "i64::from(seconds)", "i64::from(seconds as i32)"),
    ("clock not clamped at zero", "src/indexed.rs", "millis.max(0) as u64", "millis as u64"),
    ("conversion keeps the key", "src/lib.rs",
     "QuantityContinuation::ConvertedRemoval(self.remove_quantity(key))", "QuantityContinuation::NoAction"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "event_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="event-controls.", dir=work) as tmp:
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
            text = path.read_text(encoding="utf-8")
            if text.count(old) != 1:
                print(f"control {name}: pattern not found once in {rel}")
                bad += 1
                continue
            path.write_text(text.replace(old, new), encoding="utf-8")
            code, passed, failed = run(crate, target)
            path.write_text(text, encoding="utf-8")
            rejected = code != 0 and bool(failed)
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
