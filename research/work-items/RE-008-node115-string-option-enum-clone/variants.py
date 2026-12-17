#!/usr/bin/env python3
"""Negative and invariance controls for the 0x5b5b5f0 model: rebuild harness variants and compare.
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
MAIN = (HERE / "harness/app/src/main.rs").read_text()
DECL = "pub enum X { A(u64, String), B(u64, Option<String>), C(u64, Option<String>), D(u64, u64, String) }"


def copy_type(t):
    return MAIN.replace(DECL, DECL.replace("u64", t))


FWD = MAIN.replace(DECL, "pub enum X { A(String, u64), B(Option<String>, u64), C(Option<String>, u64), D(String, u64, u64) }")
for arm in ("A", "B", "C"):
    FWD = FWD.replace("X::%s(b, a) => X::%s(Clone::clone(b), Clone::clone(a))" % (arm, arm),
                      "X::%s(a, b) => X::%s(Clone::clone(a), Clone::clone(b))" % (arm, arm))
FWD = FWD.replace("X::D(b, c, a) => X::D(Clone::clone(b), Clone::clone(c), Clone::clone(a))",
                  "X::D(a, b, c) => X::D(Clone::clone(a), Clone::clone(b), Clone::clone(c))")

VARIANTS = [
    ("harness as committed", MAIN),
    ("Copy field i64", copy_type("i64")),
    ("Copy field [u8; 8]", copy_type("[u8; 8]")),
    ("Copy field [u32; 2]", copy_type("[u32; 2]")),
    ("Copy field f64", copy_type("f64")),
    ("String declared before the Copy field", FWD),
]


def build(src):
    root = V["ROOT"]
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        ws = Path(tmp) / "harness"
        shutil.copytree(HERE / "harness", ws)
        (ws / "app/src/main.rs").write_text(src)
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
    actual = target.read(V["TARGET"], 484)
    for name, src in VARIANTS:
        check(src != MAIN or name == "harness as committed", ("variant text not applied", name))
        elf = Elf(build(src))
        sym, va, size = V["function"](elf, V["SYMBOL"])
        body = elf.read(va, size)
        if size != len(actual):
            print("%-42s size %d B (target 484): extent differs" % (name, size))
            continue
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in V["relocs"](elf, va, size)]
        res = V["compare"](body, actual, fields)
        print("%-42s size %d B, relocations %s, non-relocation %d/%d, relocation-qualified %s" % (
            name, size, [f["offset"] for f in fields], res["equal_non_relocation_bytes"],
            res["non_relocation_bytes"], res["relocation_qualified"]))


if __name__ == "__main__":
    main()
