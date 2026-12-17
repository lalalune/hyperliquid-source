#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/time_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-time-replay/controls.py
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
TESTS = ["corrupted_times_are_rejected", "next_time_and_advance_match_machine_replay"]

CONTROLS = [
    ("periods round down", "src/lib.rs", "/ 30.0).ceil();", "/ 30.0).floor();"),
    ("no nanosecond cap", "src/lib.rs", ".min(i64::MAX as u128) as i64;", " as i64;"),
    ("first candidate 31 s", "src/lib.rs", "clock_add(words(stored), 30, 0)", "clock_add(words(stored), 31, 0)"),
    ("leap second kept", "src/lib.rs", "    if frac >= NANOS {\n        frac -= NANOS;\n    }\n",
     "    if frac >= 2 * NANOS {\n        frac -= NANOS;\n    }\n"),
    ("date order unsigned", "src/lib.rs", "i32::from_le_bytes(t[..4].try_into().unwrap()),",
     "u32::from_le_bytes(t[..4].try_into().unwrap()),"),
    ("dispatch keeps the first candidate", "src/lib.rs", "                    adjusted\n                } else {",
     "                    first\n                } else {"),
    ("weekday flags off by one", "src/lib.rs", ".rem_euclid(7) + 6) % 7 + 1;", ".rem_euclid(7) + 5) % 7 + 1;"),
    ("common-year bit inverted", "src/lib.rs", "u32::from(common) << 3", "u32::from(!common) << 3"),
    # Review finding a202 T1 and T6: the two branches the seeded draw never reached.
    ("leap context not taken off the elapsed time (T1)", "src/lib.rs",
     "    } else if later[1] < earlier[1] && i64::from(later[2]) >= NANOS {\n        secs -= 1;\n    }\n", "    }\n"),
    ("overflowing first candidate keeps the stored clock (T6)", "src/lib.rs",
     "clock_add(words(stored), 30, 0).unwrap_or(CLOCK_MAX)", "clock_add(words(stored), 30, 0).unwrap_or(words(stored))"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "time_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="time-controls.", dir=work) as tmp:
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
            rejected = code != 0 and "next_time_and_advance_match_machine_replay" in failed
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
