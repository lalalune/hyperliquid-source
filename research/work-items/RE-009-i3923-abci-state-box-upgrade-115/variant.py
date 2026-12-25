#!/usr/bin/env python3
"""Negative variants of the harness: rebuild with one change each and report the clone body size and matches."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify

STARTS = (0x3c13610,)
def build(edit, edit_l2):
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp, "harness")
        shutil.copytree(PACKET / "harness", h)
        toml = (h / "Cargo.toml").read_text()
        toml = re.sub(r'path = "(\.\./[^"]+)"', lambda m: 'path = "%s"' % (PACKET / "harness" / m.group(1)).resolve(), toml)
        (h / "Cargo.toml").write_text(toml)
        lib = h / "src/lib.rs"
        lib.write_text(edit(lib.read_text()))
        l2 = h / "l2/src/lib.rs"
        l2.write_text(edit_l2(l2.read_text()))
        env = dict(os.environ, CARGO_HOME=str(Path(tmp, "home")), CARGO_TARGET_DIR=str(Path(tmp, "out")), CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "--manifest-path", str(h / "Cargo.toml")]
        run = subprocess.run(cmd + ["--", "-Csave-temps", "-Csymbol-mangling-version=v0"], env=env, capture_output=True, text=True)
        if run.returncode:
            raise SystemExit(run.stderr[-2000:])
        out = []
        for o in sorted(Path(tmp, "out/release/deps").glob("upg.*.rcgu.o")):
            for name, body, rels in verify.functions(o):
                if "3upg2up" in name:
                    out.append((body, rels))
        return out


def main():
    target = verify.Target()
    same = lambda t: t
    variants = {
        "old value passed by value (convert(*a, ..)), not by reference": (
            lambda t: t.replace("l2::upgrade(&a, x, y)", "l2::upgrade(*a, x, y)"),
            lambda t: t.replace("pub fn upgrade(a: &A,", "pub fn upgrade(a: A,").replace("copy_from_slice(&a.v)", "copy_from_slice(&a.v[..])"),
        ),
        "new value without an unwinding drop (no Box<dyn Any> field)": (
            same,
            lambda t: t.replace("pub d: Option<Box<dyn std::any::Any>>, pub r: [u64; (0x42c8 - 40) / 8]", "pub r: [u64; (0x42c8 - 24) / 8]")
            .replace("[0u64; (0x42c8 - 40) / 8]", "[0u64; (0x42c8 - 24) / 8]").replace("d: None, ", ""),
        ),
    }
    for label, (edit, edit_l2) in variants.items():
        for body, rels in build(edit, edit_l2):
            hits = [hex(a) for a in STARTS if verify.equal(target, a, body, rels)]
            print("variant: %s: %d bytes, matches %s" % (label, len(body), " ".join(hits) or "none"))


if __name__ == "__main__":
    main()
