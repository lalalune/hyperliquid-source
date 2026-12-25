#!/usr/bin/env python3
"""Unwind guard drop of a cloned [Side; 2] (order-book level maps), rebuilt with Rust 1.95.0 (16 codegen units, inline threshold 300) and compared with node 115.

Static only: the probe is compiled, never run, and the node is read as bytes. The build, the object scan and the
comparison are those of research/work-items/RE-001-node115-alt-l1map-ops (imported from there). Only the probe in
src/bin, the profile (codegen-units = 16 in Cargo.toml), the LLVM inline threshold 300 and the function family names are this packet's own.
  --build DIR   compile the probe with cargo into DIR and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every free FDE for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.
"""
import importlib.util
import os
import subprocess
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py'
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', SOURCE)
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
FAMILIES = ('drop_in_place', 'clone_subtree', 'clone', 'drop', 'next_back', 'next', 'count', 'main')


def portable(symbol):
    """The mangled name without the probe crate's hash and the .llvm suffix, which depend on the build directory."""
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+side_guard_drop)', '', symbol))


def kind(symbol):
    """Name the function family from the mangled name."""
    for name in FAMILIES:
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    return 'other'


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
ops.kind = rows.kind = kind
run, compare, insert = rows.run, rows.compare, rows.insert


def compile_probe(directory):
    """As in the l1map-ops packet, with the LLVM inline threshold that keeps the IntoIter drop out of line."""
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory),
           'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps -Cllvm-args=-inline-threshold=300'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


rows.compile_probe = compile_probe

if __name__ == '__main__':
    rows.main()
