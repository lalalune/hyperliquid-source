#!/usr/bin/env python3
"""Negative controls for RE-012-node115-window-buckets-ctor: one source edit each, built and compared.

Usage, from the repository root: python3 variants.py NEW_SCRATCH_DIRECTORY
Each variant copies the probe into NEW_SCRATCH_DIRECTORY/NAME (which must not exist yet),
applies its text replacements (or replaces the file by one from src-variants/), builds it with cargo (offline, locked) and runs compare.py --quiet.
Nothing is executed.
"""
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path("research/work-items/RE-012-node115-window-buckets-ctor")
WIN = ("    let secs = if window_secs == 0 { DEFAULT_WINDOW_SECS } else { window_secs };\n"
       "    let window_ms = secs.min(MAX_WINDOW_SECS) * 1000;\n")
BRANCH = "    let window_ms = if window_secs == 0 { DEFAULT_WINDOW_SECS * 1000 } else { window_secs.min(MAX_WINDOW_SECS) * 1000 };\n"
MULFIRST = ("    let w = window_secs.min(MAX_WINDOW_SECS) * 1000;\n"
            "    let window_ms = if window_secs == 0 { DEFAULT_WINDOW_SECS * 1000 } else { w };\n")
COLLECT = "Ok((0..count.get()).map(|_| bucket.clone()).collect())"
VARIANTS = [
    ("final", "src/lib.rs", []),
    ("window-branch", "src/lib.rs", [(WIN, BRANCH)]),
    ("window-mul-first", "src/lib.rs", [(WIN, MULFIRST)]),
    ("vec-from-elem", "src/lib.rs", [(COLLECT, "Ok(vec![bucket; count.get()])")]),
    ("bucket-72-bytes", "src/lib.rs", [("    tail: Option<[u8; 10]>,", "    flag: bool,"), ("mark: None, tail: None", "mark: None, flag: false")]),
    ("no-overflow-checks", "Cargo.toml", [("overflow-checks = true", "overflow-checks = false")]),
    ("gas-auction-question-mark", "src/lib.rs", "src-variants/gas_auction_question_mark.rs"),
    ("gas-auction-flat-enum", "src/lib.rs", "src-variants/gas_auction_flat_enum.rs"),
    ("gas-auction-flat-enum-below-reordered", "src/lib.rs", "src-variants/gas_auction_flat_enum_below_reordered.rs"),
    ("gas-auction-flat-enum-repr-u16", "src/lib.rs", "src-variants/gas_auction_flat_enum_repr_u16.rs"),
    ("gas-auction-flat-enum-struct-variant", "src/lib.rs", "src-variants/gas_auction_flat_enum_struct_variant.rs"),
    ("gas-auction-flat-enum-repeat-take", "src/lib.rs", "src-variants/gas_auction_flat_enum_repeat_take.rs"),
]


def main():
    scratch = pathlib.Path(sys.argv[1]).resolve()
    scratch.mkdir(parents=True)
    for name, path, edits in VARIANTS:
        work = scratch / name
        shutil.copytree(HERE, work)
        f = work / path
        text = f.read_text()
        if isinstance(edits, str):
            text, edits = (HERE / edits).read_text(), []
        for old, new in edits:
            assert text.count(old) == 1, (name, "edit not found")
            text = text.replace(old, new)
        f.write_text(text)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
               "--manifest-path", str(work / "Cargo.toml"), "--target-dir", str(work / "target")]
        subprocess.run(cmd, check=True, env=dict(os.environ, CARGO_INCREMENTAL="0"))
        built = str(work / "target" / "release" / "probe")
        out = subprocess.run([sys.executable, "-B", str(HERE / "compare.py"), built, "--quiet"],
                             capture_output=True, text=True, check=True).stdout
        print("== " + name + ": " + " | ".join(out.strip().splitlines()[:2]))


main()
