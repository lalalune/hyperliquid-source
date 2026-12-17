#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/first_store_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/ and
requires the vector test to fail; the unmodified copy must pass. Run from the
repository root:
python3 -B research/work-items/RE-004-node115-spot-quantity-first-store-replay/controls.py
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
TESTS = ["corrupted_vectors_are_rejected", "spot_removal_matches_machine_replay"]

CONTROLS = [
    ("account tree demoted at 32 accounts (0x2db1cdd is < 32)", "&& accounts.len() < 32\n", "&& accounts.len() < 33\n"),
    ("64-account ring not promoted on a miss (0x2db1dae is > 63)", "if rows.len() >= 64 {", "if rows.len() >= 65 {"),
    ("quantity tree kept at 31 rows (0x2d2f789 is < 32)", "if quantities.len() < 32 {", "if quantities.len() < 31 {"),
    ("collection continues past an absent value (0x2346150)", ".take_while(|(_, v)| v[8] != 2)", ".take_while(|_| true)"),
    ("removed absent value returned (0x243ff51)", "removed.filter(|value| value[8] != 2)", "removed"),
    ("emptied store keeps its ring account (0x2d2f63b)", "if rows[index].1.is_empty() {", "if false {"),
    ("emptied store keeps its tree account (0x2d2f947)", "if entry.get().is_empty() {", "if false {"),
    ("a miss never erases the account (0x2d2f5f9 falls through to the erase)", "if rows[index].1.is_empty() {",
     "if removed.is_some() && rows[index].1.is_empty() {"),
    ("second store skipped after a first-store miss (0x2d2d04e)",
     "None => side_two\n            .remove_quantity(account, key)\n            .map(SpotRemoval::SideTwo),",
     "None => Err(212),"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "first_store_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="first-store-controls.", dir=work) as tmp:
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
            rejected = code != 0 and "spot_removal_matches_machine_replay" in failed
            bad += not rejected
            print(f"control {name}: exit {code}, {'rejected' if rejected else 'NOT REJECTED'}, failed {failed}")
    print("controls", "ok" if bad == 0 else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
