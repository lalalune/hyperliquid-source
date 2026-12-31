"""Recover the retry closure, its relocations and its two reserve searches from Rust."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SIBLING = HERE.parent / "RE-001-i3914-bole-three-attempt-5491190"
probe = runpy.run_path(str(SIBLING / "check.py"))
FLAGS = (probe["FLAGS"] + " -Cllvm-args=-dse-memoryssa-walklimit=180"
         " -Cllvm-args=-dse-memoryssa-scanlimit=450")


def extract(deps):
    defs = probe["functions"](deps)
    name, = [n for n in defs if "user_state8attempts" in n]
    obj, symbol = defs[name]
    body, rows = obj.body(symbol)
    fields = probe["fields"](obj, rows, symbol["st_value"])
    parts = [body]
    for field, row in zip(fields, rows, strict=True):
        dest, sym = obj.symbol(row)
        if dest.startswith(".LCPI"):
            size = obj.elf.get_section(sym["st_shndx"])["sh_entsize"]
            if size not in (8, 16):
                raise ValueError("constant width")
            at = sym["st_value"]
            field["literal"] = obj.elf.get_section(sym["st_shndx"]).data()[at:at+size].hex()
    for kind in ("search_tree", "binary_search_by"):
        dest, = {f["to"] for f in fields if kind in f["to"]}
        obj, symbol = defs[dest]
        code, relocations = obj.body(symbol)
        if relocations:
            raise ValueError("unexpected search relocation")
        parts.append(code)
    record = dict(target=probe["NODE_SHA"], symbol=name, flags=FLAGS, fields=fields,
                  sizes=list(map(len, parts)), hashes=list(map(probe["sha"], parts)))
    return b"".join(parts), json.dumps(record, indent=2, sort_keys=True) + "\n"


def build(path):
    harness = path / "harness"
    shutil.copytree(SIBLING / "harness", harness)
    subprocess.run(["git", "apply", "--no-index", str(HERE / "attempts.patch")],
                   cwd=harness, check=True)
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(path / "out"),
               CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="4")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=harness, check=True, env=env)
    return extract(path / "out/release/deps")


if __name__ == "__main__":
    mode, folder = sys.argv[1:]
    path = Path(folder).resolve()
    path.mkdir(parents=True)
    code, report = build(path)
    outputs = {"attempts.bin": code, "relocations.json": report.encode()}
    for name, data in outputs.items():
        if mode == "--write":
            (HERE / name).write_bytes(data)
        elif mode != "--check" or (HERE / name).read_bytes() != data:
            raise ValueError("rebuild differs: " + name)
        print(name, len(data), probe["sha"](data))
