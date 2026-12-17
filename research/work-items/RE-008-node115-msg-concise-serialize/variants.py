#!/usr/bin/env python3
"""Codegen-unit controls for the 0x4ec8a50 model: rebuild the harness with other profiles and compare.
Only cargo/rustc run (vendored crates, offline); the captured ELF is read, never executed."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / "verify.py"))
TOML = (HERE / "harness/Cargo.toml").read_text()


def build(cgu):
    root = V["ROOT"]
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        ws = Path(tmp) / "x" / "harness"  # same depth as the packet harness: vendor paths still resolve
        shutil.copytree(HERE / "harness", ws)
        (ws / "Cargo.toml").write_text(TOML.replace("codegen-units = 16", "codegen-units = %d" % cgu))
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        env.pop("RUSTFLAGS", None)
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(V["BUILD"], cwd=ws, env=env, check=True)
        return (Path(tmp) / "target/release/msg").read_bytes()


def main():
    (V["ROOT"] / "work").mkdir(exist_ok=True)
    Elf, check = V["Elf"], V["check"]
    check("codegen-units = 16" in TOML, "harness profile")
    target = Elf((V["ROOT"] / "artifacts/node/115/hl-node").read_bytes())
    check(V["sha"](target.data) == V["SHA"], "node 115 SHA-256")
    actual = target.read(V["TARGET"], 430)
    for cgu in (16, 4, 64, 1):
        elf = Elf(build(cgu))
        hits = [(n, v, z) for n, k, v, z in elf.symbols() if k == 2 and V["SYMBOL"] in n]
        if not hits:
            print("codegen-units = %-3d no out-of-line MsgConcise::serialize (inlined into its caller)" % cgu)
            continue
        sym, va, size = V["function"](elf, V["SYMBOL"])
        if size != len(actual):
            print("codegen-units = %-3d size %d B (target 430): extent differs" % (cgu, size))
            continue
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in V["relocs"](elf, va, size)]
        res = V["compare"](elf.read(va, size), actual, fields)
        print("codegen-units = %-3d size %d B, %d relocation fields, non-relocation %d/%d, relocation-qualified %s" % (
            cgu, size, len(fields), res["equal_non_relocation_bytes"], res["non_relocation_bytes"], res["relocation_qualified"]))


if __name__ == "__main__":
    main()
