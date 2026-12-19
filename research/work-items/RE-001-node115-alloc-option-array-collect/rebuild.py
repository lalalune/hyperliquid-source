#!/usr/bin/env python3
"""Rebuild Vec<X>::extend over mapped Arc pairs from the pair-extend probe and compare it with node #115.

Static only: the probe programs are compiled, never run, and the node is read as bytes.
  --build DIR   compile src/main.rs with cargo into DIR (release profile, 16 codegen units) and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every FDE that no other packet registers for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.

The comparison, operand resolution and constant checks are the unchanged code of RE-001-node115-alt-l1map-rows
(imported through RE-001-node115-alt-l1map-ops). Only the build, the object scan and the names differ.
Function names start with the profile that emitted them (u16:).
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", HERE.parent / "RE-001-node115-alt-l1map-ops/rebuild.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
rows.MINIMUM = 128  # the one-element collectors are 139 bytes
PROFILES = (("u16", "release"),)
CRATE = re.compile(r"Cs[0-9A-Za-z]+_(?=10optcollect)")
FAMILIES = ("spec_extend", "from_iter", "extend_trusted", "extend_desugared", "extend", "next", "drop")


def portable(symbol):
    return re.sub(r"\.llvm\.\d+", "", CRATE.sub("C", symbol))


def compile_probe(directory):
    flags = "-Csymbol-mangling-version=v0 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all"
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": flags}
    for _, profile in PROFILES:
        subprocess.run(["cargo", "+1.95.0", "build", "--profile", profile, "--locked", "--offline"], cwd=HERE, env=env, check=True)


def functions(directory):
    """Every function of each profile build whose copies in that build have one body, named profile:symbol."""
    found, repeated = {}, set()
    for job, profile in PROFILES:
        objects = []
        for path in sorted((Path(directory) / profile / "deps").glob("optcollect-*.o")):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            obj = rows.insert.Object(path)
            obj.others = objects
            objects.append(obj)
            for name, kind, section, value, size in obj.symbols:
                if kind != 2 or not section or size < rows.MINIMUM:
                    continue
                code = obj.content(section)[value:value + size]
                links = [(a - value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value + size]
                table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table." + name), None)
                key = job + ":" + portable(name)
                if found.get(key, (code,))[0] != code:
                    repeated.add(key)
                found.setdefault(key, (code, links, obj.content(table) if table else b"", obj))
    return {k: v for k, v in found.items() if k not in repeated}


def kind(symbol):
    """Name the generic function family from the mangled name."""
    symbol = symbol.split(":", 1)[1]
    for name in FAMILIES:
        if re.search(r"(?<!\d)%d%s" % (len(name), name), symbol):
            return name
    raise ValueError(symbol)


rows.HERE = ops.HERE = HERE
rows.portable = ops.portable = portable
rows.compile_probe = compile_probe
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == "__main__":
    rows.main()
