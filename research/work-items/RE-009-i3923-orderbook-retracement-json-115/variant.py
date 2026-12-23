#!/usr/bin/env python3
"""Rebuild the harness with other payload words and report which bodies match.

  variant.py      build each variant in a temporary copy and report each writer
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

VARIANTS = {
    "Freeze payloads (Decibps(u64), Px<M>(NonZeroU64))": [
        ("pub struct Decibps(pub AtomicU64);", "pub struct Decibps(pub u64);"),
        ("pub struct Px<M>(pub AtomicU64, pub PhantomData<M>);", "pub struct Px<M>(pub std::num::NonZeroU64, pub PhantomData<M>);"),
        ("use std::sync::atomic::AtomicU64;\n", ""),
    ],
    "Cell payloads (Decibps(Cell<u64>), Px<M>(Cell<u64>))": [
        ("pub struct Decibps(pub AtomicU64);", "pub struct Decibps(pub std::cell::Cell<u64>);"),
        ("pub struct Px<M>(pub AtomicU64, pub PhantomData<M>);", "pub struct Px<M>(pub std::cell::Cell<u64>, pub PhantomData<M>);"),
        ("use std::sync::atomic::AtomicU64;\n", ""),
    ],
}


def build(src_dir):
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
        env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=out, RUSTFLAGS="-C save-temps")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        cmd += ["--manifest-path", str(Path(src_dir) / "Cargo.toml")]
        run = subprocess.run(cmd, env=env, cwd=str(verify.ROOT), capture_output=True, text=True)
        if run.returncode:
            raise RuntimeError(run.stderr[-3000:])
        found = {}
        for p in sorted(Path(out, "release/deps").glob(verify.CRATE + "-*.rcgu.o")):
            if not p.name.endswith(".rcgu.o.rcgu.o"):
                for name, body, rels in verify.functions(p):
                    found.setdefault(name, (body, rels))
        return found


def main():
    target = verify.Target()
    specs = json.loads((PACKET / "specs.json").read_text())
    starts = [int(t, 16) for spec in specs for t in spec["starts"]]
    for title, edits in VARIANTS.items():
        with tempfile.TemporaryDirectory(dir=str(PACKET.parent)) as tmp:  # same depth as harness/ for the relative patch paths
            dst = Path(tmp) / "harness"
            shutil.copytree(PACKET / "harness", dst)
            f = dst / "src/retracement.rs"
            text = f.read_text()
            for old, new in edits:
                if old not in text:
                    raise SystemExit("edit not applicable: " + old)
                text = text.replace(old, new)
            f.write_text(text)
            built = build(dst)
        print("variant: " + title)
        for spec in specs:
            for name in sorted(n for n in built if all(p in n for p in spec["symbol"])):
                body, rels = built[name]
                if len(body) not in {target.fde[s] - s for s in starts}:
                    continue
                hits = [hex(s) for s in starts if verify.equal(target, s, body, rels)]
                print("  %s: %d bytes, matches %s" % (spec["label"], len(body), " ".join(hits) or "none"))


if __name__ == "__main__":
    main()
