#!/usr/bin/env python3
"""Negative controls for the pair-list harness: rebuild edited copies and show that 0x1cfdaf0 is no longer matched.

Usage: controls.py --out DIR
Each variant copies the harness into DIR, applies one edit and builds it at 8 codegen units with the
unit-sweep wrapper. It prints the size of each bulk_push body and whether any body equals #115 outside relocations.
"""
import argparse, importlib.util, os, shutil, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("pair_check", HERE / "check.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
check = mod.check
START = 0x1cfdaf0
VARIANTS = {
    "as committed": [],
    "without x_big": [("main.rs", ", x_big as fn(&mut _)", "")],
    "without collect0/remove0": [("lib.rs", "pub fn collect0(", "fn collect0("), ("lib.rs", "pub fn remove0(", "fn remove0(")],
    "without remove": [("main.rs", ", remove as fn(&mut _, &_) -> _", "")],
    "value S2<u128, V0>": [("lib.rs", "pub type V = S2<[u64; 2], V0>;", "pub type V = S2<u128, V0>;")],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    out = Path(ap.parse_args().out).resolve()
    node = check.harness.Node()
    for i, (name, edits) in enumerate(VARIANTS.items()):
        src = out / ("v%d" % i)
        shutil.rmtree(src, ignore_errors=True)
        shutil.copytree(HERE / "harness/pair-list", src)
        for f, old, new in edits:
            path = src / "src" / f
            text = path.read_text()
            assert text.count(old) == 1, (name, old)
            path.write_text(text.replace(old, new))
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "SWEEP_UNITS": "8", "RUSTC_WRAPPER": str(check.UNITS),
               "CARGO_TARGET_DIR": str(src / "target")}
        run = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--manifest-path",
                              str(src / "Cargo.toml")], env=env, capture_output=True, text=True)
        assert run.returncode == 0 or "linking with" in run.stderr, run.stderr[-2000:]
        paths = [p for p in sorted((src / "target/release/deps").glob("*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]
        fns = [fn for p in paths for fn in check.harness.functions([p], "btree6append")]
        sizes = sorted({len(fn.body) for fn in fns})
        hit = any(check.harness.match(node, START, fn) for fn in fns)
        print("%-26s bulk_push sizes %s; equal to 0x1cfdaf0 outside relocations: %s" % (name, sizes, hit))
        shutil.rmtree(src / "target", ignore_errors=True)


if __name__ == "__main__":
    main()
