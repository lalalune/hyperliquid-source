#!/usr/bin/env python3
"""Rebuild source variants of the harness and compare 0x2c32660 (negative results for the README)."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

LIB, MAIN = "src/lib.rs", "src/main.rs"
VARIANTS = {
    "as committed": [],
    "prep marked inline (MIR-inlinable)": [(LIB, "        pub fn $prep(", "        #[inline]\n        pub fn $prep(")],
    "Key without repr(align)": [(LIB, "#[repr(align(4))]\n", "")],
    "Key align 8": [(LIB, "repr(align(4))", "repr(align(8))")],
    "flag: bool and limit: u64 in place of Option<u64>": [
        (LIB, "max: Option<u64>) -> Result<S, Err>", "flag: bool, limit: u64) -> Result<S, Err>"),
        (LIB, "matches!(max, Some(l) if amt > l)", "flag && amt > limit"),
        (MAIN, "idx: usize, max: Option<u64>)", "idx: usize, flag: bool, limit: u64)"),
        (MAIN, "Key(*user), it, max)", "Key(*user), it, flag, limit)"),
        (MAIN, "black_box(4), black_box(Some(9))", "black_box(4), black_box(true), black_box(9)"),
    ],
}


def main():
    target = verify.Target()
    va = 0x2c32660
    want = target.body(va)
    for name, edits in VARIANTS.items():
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "harness"
            shutil.copytree(verify.HARNESS, h)
            lock = h / "Cargo.toml"
            lock.write_text(lock.read_text().replace("../../../../src/", str(verify.ROOT / "src") + "/"))
            for f, a, b in edits:
                p = h / f
                text = p.read_text()
                if a not in text:
                    raise SystemExit("variant %r: text not found in %s" % (name, f))
                p.write_text(text.replace(a, b))
            verify.HARNESS = h
            built = verify.build()
            verify.HARNESS = PACKET / "harness"
            hits = [n for n in built if "6step_a4step" in n]
            body, rels = built[hits[0]]
            if len(body) == len(want):
                d = len(verify.compare(body, want, rels)["non_relocation_difference_offsets"])
                print("%-50s %4d B  %3d differing bytes outside relocations" % (name, len(body), d))
            else:
                print("%-50s %4d B  (target %d B)" % (name, len(body), len(want)))


if __name__ == "__main__":
    main()
