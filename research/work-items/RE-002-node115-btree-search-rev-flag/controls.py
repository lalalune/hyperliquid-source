#!/usr/bin/env python3
"""Negative controls for the rev-flag harness: rebuild edited copies and show that 0x1d660c0 is no longer matched.

Usage: controls.py --out DIR
Each variant copies the harness into DIR, applies one edit and builds it at 16 codegen units with the
unit-sweep wrapper. It prints the size of each search_tree body and whether any body equals #115 outside relocations.
"""
import argparse, importlib.util, os, shutil, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rev_check", HERE / "check.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
check = mod.check
START = 0x1d660c0
OLD = "pub enum Kind { Empty, With(bool) }"
KR = ("lib.rs", "pub type K = Reverse<Kind>;", "pub type K = Kind;")
VARIANTS = dict([
    ("as committed", []),
    ("derived enum, no Reverse", [KR, ("main.rs", "std::cmp::Reverse(Kind::With(true))", "Kind::With(true)")]),
    ("Reverse<Option<bool>>", [("lib.rs", "pub type K = Reverse<Kind>;", "pub type K = Reverse<Option<bool>>;"),
                               ("main.rs", "std::cmp::Reverse(Kind::With(true))", "std::cmp::Reverse(Some(true))")]),
    ("With(Reverse<bool>) first", [("lib.rs", OLD, OLD.replace("Empty, With(bool)", "With(Reverse<bool>), Empty")), KR,
                                   ("main.rs", "std::cmp::Reverse(Kind::With(true))", "Kind::With(std::cmp::Reverse(true))")]),
])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    out = Path(ap.parse_args().out).resolve()
    node = check.harness.Node()
    for i, (name, edits) in enumerate(VARIANTS.items()):
        src = out / ("v%d" % i)
        shutil.rmtree(src, ignore_errors=True)
        shutil.copytree(HERE / "harness/rev-flag", src)
        for f, old, new in edits:
            path = src / "src" / f
            text = path.read_text()
            assert text.count(old) == 1, (name, old)
            path.write_text(text.replace(old, new))
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "SWEEP_UNITS": "16", "RUSTC_WRAPPER": str(check.UNITS),
               "CARGO_TARGET_DIR": str(src / "target")}
        run = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--manifest-path",
                              str(src / "Cargo.toml")], env=env, capture_output=True, text=True)
        assert run.returncode == 0 or "linking with" in run.stderr, run.stderr[-2000:]
        paths = [p for p in sorted((src / "target/release/deps").glob("*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]
        fns = [fn for p in paths for fn in check.harness.functions([p], "btree6search")]
        sizes = sorted({len(fn.body) for fn in fns})
        hit = any(check.harness.match(node, START, fn) for fn in fns)
        print("%-26s search_tree sizes %s; equal to 0x1d660c0 outside relocations: %s" % (name, sizes, hit))
        shutil.rmtree(src / "target", ignore_errors=True)


if __name__ == "__main__":
    main()
