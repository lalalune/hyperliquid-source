#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/removal_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-removal-replay/controls.py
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
TESTS = ["corrupted_removals_are_rejected", "removal_matches_machine_replay"]

CONTROLS = [
    ("quantity tree kept at 32 entries (0x2d2d417 is < 32)", "if tree.len() >= 32 {", "if tree.len() >= 33 {"),
    ("collection continues past an absent value (0x237a500)", ".take_while(|(_, v)| v[34] != 2),",
     ".take_while(|_| true),"),
    ("ring removal accepts an absent value (0x2d2d610)", "    if value[34] == 2 {\n        return Err(212);\n    }\n", ""),
    ("tree removal accepts an absent value (0x2d2d610)", "removed.filter(|v| v[34] != 2)", "removed.filter(|_| true)"),
    ("a miss does not demote the quantity tree (0x2d2d40c)", "let cleanup_account = self.demote_small_tree();",
     "let cleanup_account = removed.is_some() && self.demote_small_tree();"),
    ("emptied ring store keeps its account (0x2d2d6a9)", "        cleanup_account: ring.is_empty(),",
     "        cleanup_account: false,"),
    ("account ring keeps the emptied account (0x2d2d7f5)",
     "                if removed.cleanup_account {\n                    rows.remove(index);\n                }\n", ""),
    ("account tree kept at 31 accounts (0x2d2d772 is < 32)", "if tree.len() < 32 {", "if tree.len() < 31 {"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "removal_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="removal-controls.", dir=work) as tmp:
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
        text = path.read_text()
        for name, old, new in CONTROLS:
            if text.count(old) != 1:
                print(f"control {name}: pattern not found once in src/lib.rs")
                bad += 1
                continue
            path.write_text(text.replace(old, new))
            code, passed, failed = run(crate, target)
            path.write_text(text)
            rejected = code != 0 and "removal_matches_machine_replay" in failed
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
