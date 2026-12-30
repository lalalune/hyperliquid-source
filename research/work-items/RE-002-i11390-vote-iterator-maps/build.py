"""Rebuild the existing vote-ordering probe in fresh directories without a node image."""
import argparse
from pathlib import Path
import os
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SEED = "RE-002-node115-alloc-p03-vote-next-candidate"
ORDERING = "RE-001-node115-alt-vote-ordering"
MODES = ("original", "iterator", "scalar", "byte")
SOURCE = {
    SEED: ("probe/pr/Cargo.toml", "probe/pr/Cargo.lock", "probe/pr/src/lib.rs",
           "probe/vo/Cargo.toml", "probe/vo/src/lib.rs"),
    ORDERING: ("base-types/Cargo.toml", "base-types/src/lib.rs", "src/action.rs", "src/l1_map.rs"),
}


def change(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected one occurrence of {old}")
    return text.replace(old, new)


def stage(out, mode):
    out.mkdir(parents=True)
    for folder, names in SOURCE.items():
        for name in names:
            dst = out / folder / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE.parent / folder / name, dst)
    if mode != "original":
        # Preserve both representations and comparison order. Put the
        # out-of-line boundary around iterator equality instead of tree next.
        path = out / ORDERING / "src/l1_map.rs"
        src = path.read_text(encoding="utf-8")
        begin = src.index("#[inline(never)]\nfn next_large")
        end = src.index("impl<'a, K, V> Iterator for Entries", begin)
        src = change(src[:begin] + src[end:], "next_large(e)", "e.next()")
        src = change(src, "self.iter().eq(other.iter())", "equal(self.iter(), other.iter())")
        path.write_text(src + """
#[inline(never)]
fn equal<K: PartialEq, V: PartialEq>(a: Iter<'_, K, V>, b: Iter<'_, K, V>) -> bool {
    a.eq(b)
}
""", encoding="utf-8")
    if mode in ("scalar", "byte"):
        # Only TT.s changes. Other uses of Index, in particular the token
        # and outcome indices, keep their original types.
        path = out / ORDERING / "src/action.rs"
        row = "s: UnvalidatedMap<Index, UnvalidatedReferenceOracleConfigChange>"
        key = "ReferenceOracleScalar" if mode == "scalar" else "u8"
        src = change(path.read_text(encoding="utf-8"), row, row.replace("Index", key))
        if mode == "scalar":
            src += """
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleScalar { UsdtUsdcPx, NativePx }
"""
        path.write_text(src, encoding="utf-8")


def build(out):
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", RUSTFLAGS="")
    for mode in MODES:
        path = out.resolve() / mode
        stage(path, mode)
        print("build", mode, flush=True)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--locked", "--offline",
                        "--lib", "--manifest-path", str(path / SEED / "probe/pr/Cargo.toml"),
                        "--target-dir", str(path / "target"), "--", "-Csave-temps"],
                       cwd=path, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="directory for the four new build directories")
    build(parser.parse_args().out)
