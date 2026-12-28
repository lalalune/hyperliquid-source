#!/usr/bin/env python3
"""Negative variant of the harness: rebuild with one change each and report the clone body size and matches."""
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

STARTS = (0x3d17fc0, 0x5b3ea20, 0x51f5970, 0x3d1d060, 0x51f9680, 0x5b54bc0)
FN_POINTER = """#[unsafe(no_mangle)]
pub fn keep() {
    black_box(<A::Action as Clone>::clone as fn(&A::Action) -> A::Action);
    black_box(<A::payloads::multi_sig::MultiSigAction as Clone>::clone as fn(&A::payloads::multi_sig::MultiSigAction) -> A::payloads::multi_sig::MultiSigAction);
}
"""


def build(edit):
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp, "harness")
        shutil.copytree(PACKET / "harness", h)
        toml = (h / "Cargo.toml").read_text(encoding="utf-8")
        toml = re.sub(r'path = "(\.\./[^"]+)"', lambda m: 'path = "%s"' % (PACKET / "harness" / m.group(1)).resolve(), toml)
        (h / "Cargo.toml").write_text(toml, encoding="utf-8")
        lib = h / "src/lib.rs"
        lib.write_text(edit(lib.read_text(encoding="utf-8")), encoding="utf-8")
        env = dict(os.environ, CARGO_HOME=str(Path(tmp, "home")), CARGO_TARGET_DIR=str(Path(tmp, "out")), CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "--manifest-path", str(h / "Cargo.toml")]
        run = subprocess.run(cmd + ["--", "-Csave-temps", "-Csymbol-mangling-version=v0"], env=env, capture_output=True, text=True)
        if run.returncode:
            raise SystemExit(run.stderr[-2000:])
        out = []
        for o in sorted(Path(tmp, "out/release/deps").glob("msc.*.rcgu.o")):
            for name, body, rels in verify.functions(o):
                if ("multi_sig..MultiSigAction" in name or "node115_action_traits..Action$u20$as" in name) and "5clone17h" in name:
                    out.append((body, rels))
        return out


def main():
    target = verify.Target()
    variants = {
        "clones taken as fn pointers (address-taken, keeps the sret return in rax)": lambda s: s[: s.index(chr(35) + "[unsafe(no_mangle)]")] + FN_POINTER,
    }
    for label, edit in variants.items():
        for body, rels in build(edit):
            hits = [hex(a) for a in STARTS if verify.equal(target, a, body, rels)]
            print("variant: %s: %d bytes, matches %s" % (label, len(body), " ".join(hits) or "none"))


if __name__ == "__main__":
    main()
