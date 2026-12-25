#!/usr/bin/env python3
"""Unstable sort entry (ipnsort) of 0xb8-byte rows, rebuilt with Rust 1.95.0 at three codegen units and compared with node 115.

Static only: the probe is compiled, never run, and the node is read as bytes. The build, the object scan and the
comparison are those of research/work-items/RE-001-node115-alt-l1map-ops (imported from there). Only the probe in
src/bin, the profile (codegen-units = 3 in Cargo.toml) and the function family names are this packet's own.
  --build DIR   compile the probe with cargo into DIR and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every free FDE for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py'
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', SOURCE)
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
FAMILIES = ('ipnsort', 'quicksort', 'heapsort', 'median3_rec', 'insertion_sort_shift_left', 'swap_unchecked',
            'swap_nonoverlapping_chunks', 'hash_b8_un', 'main')


def portable(symbol):
    """The mangled name without the probe crate's hash and the .llvm suffix, which depend on the build directory."""
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+ipnsort_b8)', '', symbol))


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

if __name__ == '__main__':
    rows.main()
