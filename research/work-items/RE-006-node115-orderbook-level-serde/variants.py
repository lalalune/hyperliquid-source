#!/usr/bin/env python3
"""Rebuild the harness with one source change at a time and compare the pretty JSON level writer.

Each variant drops one build device or changes one skip test; the log shows that none of
them reproduces 0x4495c70 and so why the recorded source keeps them.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

LEVELS, LIB = "src/levels.rs", "src/lib.rs"
CELL = "    pub c: std::cell::Cell<()>,\n"
VARIANTS = {
    "recorded source": [],
    "Cell field replaced by () (Level is Freeze)": [(LEVELS, CELL, "    pub c: (),\n")],
    "Option fields skipped with Option::is_none": [
        (LEVELS, '#[serde(skip_serializing_if = "is_default")]\n    pub f', '#[serde(skip_serializing_if = "Option::is_none")]\n    pub f'),
        (LEVELS, '#[serde(skip_serializing_if = "is_default")]\n    pub l', '#[serde(skip_serializing_if = "Option::is_none")]\n    pub l'),
        (LEVELS, '#[serde(skip_serializing_if = "is_default")]\n    pub z', '#[serde(skip_serializing_if = "Option::is_none")]\n    pub z'),
    ],
    "q skipped with VecDeque::is_empty": [(LEVELS, 'skip_serializing_if = "deque_is_empty"', 'skip_serializing_if = "VecDeque::is_empty"')],
    "deque test inlinable": [(LIB, "    #[inline(never)]\n    pub fn deque_is_empty", "    pub fn deque_is_empty")],
}


def main():
    target = verify.Target()
    va = 0x4495C70
    want = target.fde[va] - va
    for name, edits in VARIANTS.items():
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as home:
            work = Path(tmp, "research/work-items", PACKET.name)
            shutil.copytree(PACKET / "harness", work / "harness")
            os.symlink(ROOT / "src", Path(tmp, "src"))
            for rel, old, new in edits:
                p = work / "harness" / rel
                text = p.read_text()
                if text.count(old) != 1:
                    raise SystemExit("%s: edit not found in %s" % (name, rel))
                p.write_text(text.replace(old, new))
            out = Path(tmp, "out")
            env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-C save-temps")
            cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(work / "harness/Cargo.toml")]
            run = subprocess.run(cmd, env=env, cwd=tmp, capture_output=True, text=True)
            if run.returncode:
                raise SystemExit(run.stderr[-2000:])
            rows = []
            for p in sorted(Path(out, "release/deps").glob(verify.CRATE + "-*.rcgu.o")):
                if p.name.endswith(".rcgu.o.rcgu.o"):
                    continue
                for sym, body, rels in verify.functions(p):
                    if "levels" in sym and "Level$GT$9serialize" in sym:
                        diff = None
                        if len(body) == want:
                            diff = len(verify.compare(body, target.body(va), rels)["non_relocation_difference_offsets"])
                        rows.append((diff is None, diff or 0, abs(len(body) - want), len(body), diff))
            best = min(rows)
            print("%-45s closest Level writer: %4d B (target %d B), differing bytes: %s" % (name, best[3], want, best[4]))


if __name__ == "__main__":
    main()
