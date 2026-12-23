#!/usr/bin/env python3
"""Rebuild DedupSortedIter::next for a key layout read from node #115 inside a copy of a sysroot-census harness, and compare it.

Static only: the harness is compiled, never run, and the node is read as bytes.
  --build DIR   compile the harness with cargo into DIR/<build> and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The harness is RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_md with one function added at the end of
its crate hl_n5mma_lib and that crate built at codegen-units = 16 instead of 2. The comparison is the one of
RE-001-node115-alt-l1map-ops (via RE-002-node115-alloc-p03-next-layouts); only the probe, the names and the build differ.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
HARNESS = HERE/'harness'
spec = importlib.util.spec_from_file_location('alloc_p03_nexts_rebuild', HERE.parent/'RE-002-node115-alloc-p03-next-layouts/rebuild.py')
nexts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nexts)
ops, rows = nexts.ops, nexts.rows

# Build name and the codegen-unit count written in harness/Cargo.toml for hl_n5mma_lib.
BUILDS = [("lma-16", 16)]
CRATE = "12hl_n5mma_lib"
# Only functions instantiated for the types added to the harness (the key below); the census owns the rest.
ADDED = re.compile(r"12hl_n5mma_lib3Key")


def compile_probe(directory):
    for build, _ in BUILDS:
        env = {**os.environ, "CARGO_TARGET_DIR": str(Path(directory)/build), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "-p", "hl_n5m_bin"], cwd=HARNESS, env=env, check=True)


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=' + CRATE + ')', '', symbol))


def scan(directory):
    """ops.functions for the harness binary hl_n5m_bin: every function whose copies have one body."""
    found, repeated = {}, set()
    objects = []
    for path in sorted((Path(directory)/'release/deps').glob('hl_n5m_bin-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < rows.MINIMUM:
                continue
            code = obj.content(section)[value:value+size]
            links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            if found.get(portable(name), (code,))[0] != code:
                repeated.add(portable(name))
            found.setdefault(portable(name), (code, links, obj.content(table) if table else b'', obj))
    return {k: v for k, v in found.items() if k not in repeated}


def functions(directory):
    out = {}
    for build, _ in BUILDS:
        for name, entry in scan(Path(directory)/build).items():
            if ADDED.search(name) and len(entry[0])-4*len(entry[1]) >= nexts.UNMASKED:
                out[build+":"+name] = entry
    return out


ops.HERE = rows.HERE = nexts.HERE = HERE
ops.portable = rows.portable = nexts.portable = portable
rows.functions = nexts.functions = functions
ops.compile_probe = rows.compile_probe = nexts.compile_probe = compile_probe
insert, run, compare, UNMASKED = rows.insert, rows.run, rows.compare, nexts.UNMASKED

if __name__ == '__main__':
    rows.main()
