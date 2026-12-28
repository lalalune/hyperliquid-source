#!/usr/bin/env python3
"""Negative and invariance controls for the 0x5b5b7e0 model: rebuild harness variants and compare.
Only cargo/rustc/cc run; the captured ELF is read, never executed, and no harness is run."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / "verify.py"))
MAIN = (HERE / "harness/app/src/main.rs").read_text(encoding="utf-8")
DECL = "pub enum E { A([u64; 3]), B([u64; 3]), C(Inner), D, F, G([u64; 3]) }"
INNER = "pub enum Inner { Map(BTreeMap<u64, u64>), Deque(VecDeque<([u8; 20], u64)>) }"
MANUAL = ("impl Clone for Inner { fn clone(&self) -> Self { match self { "
          "Inner::Map(a) => Inner::Map(Clone::clone(a)), Inner::Deque(a) => Inner::Deque(Clone::clone(a)) } } }")


def payload(t):
    return MAIN.replace(DECL, "pub enum E { A(%s), B(%s), C(Inner), D, F, G(%s) }" % (t, t, t))


VARIANTS = [
    ("harness as committed", MAIN),
    ("payload u8", payload("u8")),
    ("payload u64", payload("u64")),
    ("payload (u64, u64)", payload("(u64, u64)")),
    ("payload [u8; 20]", payload("[u8; 20]")),
    ("inner order Deque first",
     MAIN.replace(INNER, "pub enum Inner { Deque(VecDeque<([u8; 20], u64)>), Map(BTreeMap<u64, u64>) }")),
    ("hand-written match on Inner (no derive)",
     MAIN.replace(chr(35) + "[derive(Clone)]\n" + INNER, INNER + "\n" + MANUAL)),
]


def build(src):
    root = V["ROOT"]
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        ws = Path(tmp) / "harness"
        shutil.copytree(HERE / "harness", ws)
        (ws / "app/src/main.rs").write_text(src, encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        env.pop("RUSTFLAGS", None)
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-q"], cwd=ws, env=env, check=True)
        return (Path(tmp) / "target/release/pair").read_bytes()


def main():
    (V["ROOT"] / "work").mkdir(exist_ok=True)
    Elf, check = V["Elf"], V["check"]
    target = Elf((V["ROOT"] / "artifacts/node/115/hl-node").read_bytes())
    check(V["sha"](target.data) == V["SHA"], "node 115 SHA-256")
    actual = target.read(V["TARGET"], 258)
    for name, src in VARIANTS:
        check(src != MAIN or name == "harness as committed", ("variant text not applied", name))
        elf = Elf(build(src))
        sym, va, size = V["function"](elf, V["SYMBOL"])
        body = elf.read(va, size)
        if size != len(actual):
            print("%-42s size %d B (target 258): extent differs" % (name, size))
            continue
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in V["relocs"](elf, va, size)]
        res = V["compare"](body, actual, fields)
        print("%-42s size %d B, relocations %s, non-relocation %d/%d, relocation-qualified %s" % (
            name, size, [f["offset"] for f in fields], res["equal_non_relocation_bytes"],
            res["non_relocation_bytes"], res["relocation_qualified"]))


if __name__ == "__main__":
    main()
