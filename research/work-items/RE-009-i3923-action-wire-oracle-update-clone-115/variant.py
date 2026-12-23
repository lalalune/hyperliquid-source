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

STARTS = (0x3bccc80, 0x5152900, 0x5ad0d90)
LOCAL_W = """use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Big(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct W<K, V>(pub Rep<K, V>);
"""
FN_POINTER = """#[unsafe(no_mangle)]
pub fn keep() {
    black_box(<ValidatorL1UpdateReferenceOracleAction as Clone>::clone as fn(&ValidatorL1UpdateReferenceOracleAction) -> ValidatorL1UpdateReferenceOracleAction);
}
"""


def build(edit):
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp, "harness")
        shutil.copytree(PACKET / "harness", h)
        toml = (h / "Cargo.toml").read_text()
        toml = re.sub(r'path = "(\.\./[^"]+)"', lambda m: 'path = "%s"' % (PACKET / "harness" / m.group(1)).resolve(), toml)
        (h / "Cargo.toml").write_text(toml)
        lib = h / "src/lib.rs"
        lib.write_text(edit(lib.read_text()))
        env = dict(os.environ, CARGO_HOME=str(Path(tmp, "home")), CARGO_TARGET_DIR=str(Path(tmp, "out")), CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "--manifest-path", str(h / "Cargo.toml")]
        run = subprocess.run(cmd + ["--", "-Csave-temps", "-Csymbol-mangling-version=v0"], env=env, capture_output=True, text=True)
        if run.returncode:
            raise SystemExit(run.stderr[-2000:])
        out = []
        for o in sorted(Path(tmp, "out/release/deps").glob("vro.*.rcgu.o")):
            for name, body, rels in verify.functions(o):
                if "ValidatorL1UpdateReferenceOracleAction" in name and "clone" in name:
                    out.append((body, rels))
        return out


def main():
    target = verify.Target()
    variants = {
        "map wrapper W defined in the same crate": lambda s: s.replace("use l1::W;", LOCAL_W),
        "clone taken as a fn pointer (address-taken, keeps the sret return in rax)": lambda s: s[: s.index(chr(35) + "[unsafe(no_mangle)]")] + FN_POINTER,
    }
    for label, edit in variants.items():
        for body, rels in build(edit):
            hits = [hex(a) for a in STARTS if verify.equal(target, a, body, rels)]
            print("variant: %s: %d bytes, matches %s" % (label, len(body), " ".join(hits) or "none"))


if __name__ == "__main__":
    main()
