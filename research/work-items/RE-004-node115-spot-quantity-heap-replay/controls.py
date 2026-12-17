#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/heap_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-heap-replay/controls.py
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
TESTS = ["corrupted_queues_are_rejected", "queue_push_matches_machine_replay"]
MAIN = "queue_push_matches_machine_replay"

# Each control is a list of (old, new) replacements in src/lib.rs's enqueue_side_two.
CONTROLS = [
    ("date compared unsigned", [("-> (i32, u32, u32, &[u8], u64)", "-> (u32, u32, u32, &[u8], u64)"),
                                ("i32::from_le_bytes(row[8..12].try_into().unwrap()),",
                                 "u32::from_le_bytes(row[8..12].try_into().unwrap()),")]),
    ("seconds ignored", [("            u32::from_le_bytes(row[12..16].try_into().unwrap()),\n", "            0,\n")]),
    ("nanoseconds ignored", [("            u32::from_le_bytes(row[16..20].try_into().unwrap()),\n", "            0,\n")]),
    ("account ignored", [("            &row[20..],\n", "            &row[40..],\n")]),
    ("key ignored", [("            u64::from_le_bytes(row[..8].try_into().unwrap()),\n", "            0,\n")]),
    ("maximum heap", [("if priority(&heap[parent]) <= priority(entry) {", "if priority(&heap[parent]) >= priority(entry) {")]),
    ("parent index halved", [("let parent = (index - 1) / 2;", "let parent = index / 2;")]),
    ("entry left at the end", [("    heap[index] = *entry;\n}", "}")]),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "heap_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="heap-controls.", dir=work) as tmp:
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
        path = crate / "src/lib.rs"
        for name, edits in CONTROLS:
            text = changed = path.read_text()
            missing = [old for old, _ in edits if changed.count(old) != 1]
            for old, new in edits:
                changed = changed.replace(old, new)
            if missing:
                print(f"control {name}: pattern not found once: {missing}")
                bad += 1
                continue
            path.write_text(changed)
            code, passed, failed = run(crate, target)
            path.write_text(text)
            rejected = code != 0 and MAIN in failed
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
