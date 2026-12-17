#!/usr/bin/env python3
"""Negative controls for src/node115-spot-scalar-conversions/tests/view_vectors.rs.

Each control plants one wrong rule in a scratch copy of the crate under work/
and requires the vector test to fail; the unmodified copy must pass. Run from
the repository root: python3 -B research/work-items/RE-004-node115-spot-twap-view-units/controls.py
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
# The crate includes ../../node115-u64-key-hash/lib.rs, whose tests read the smoke table.
COPIED = (CRATE, "src/node115-u64-key-hash", "research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv")

CONTROLS = [
    ("0x2a81550 checks the price scale even for a zero price", "src/lib.rs",
     """    let price = match word(24) {
        0 => None,
        value => {
            let exponent = token(quote)?
                .field_49
                .checked_sub(token(base)?.field_48)
                .ok_or(Stop::DecimalScale)?;
            Some(value as f64 / divisor(exponent))
        }
    };
""",
     """    let exponent = token(quote)?
        .field_49
        .checked_sub(token(base)?.field_48)
        .ok_or(Stop::DecimalScale)?;
    let price = match word(24) {
        0 => None,
        value => Some(value as f64 / divisor(exponent)),
    };
"""),
    ("notional divided by 1e6 instead of 1e8", "src/lib.rs",
     "fixed_eight: word(56) as f64 / 100_000_000.0,",
     "fixed_eight: word(56) as f64 / 1_000_000.0,"),
    ("correctly rounded powers of ten instead of the iterated tables", "src/lib.rs",
     "(0..exponent).fold(1.0, |v, _| v * 10.0)",
     'format!("1e{exponent}").parse::<f64>().unwrap()'),
    ("interval truncates the milliseconds instead of rounding", "src/lib.rs",
     "let scaled = (value * 1000.0).round();",
     "let scaled = (value * 1000.0).trunc();"),
    ("outcome side bit inverted", "src/lib.rs",
     "let side = u64::from(base != first);",
     "let side = u64::from(base == first);"),
    ("flag bytes kept in state order", "src/indexed.rs",
     "flags: [record[58], record[56], record[57]],",
     "flags: [record[56], record[57], record[58]],"),
]


def run(crate, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         str(crate / "Cargo.toml"), "--test", "view_vectors"],
        capture_output=True, text=True, env=env)
    failed = sorted(set(re.findall(r"^test (\w+) \.\.\. FAILED$", result.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.M)))
    return result.returncode, passed, failed


def main():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="view-controls.", dir=work) as tmp:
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
        ok = code == 0 and not failed and passed == ["matches_interpreted_native_views", "stored_durations_round_trip"]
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
