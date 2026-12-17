#!/usr/bin/env python3
"""Rebuild `L1Map` construction from unordered rows and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-ops. Only the crate and the names differ.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
scan = ops.functions


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=10l1map_bulk)', '', symbol))


def functions(directory):
    """Functions that mention this crate; the binary also links the standard library's own objects."""
    return {name: entry for name, entry in scan(directory).items() if '10l1map_bulk' in name}


def kind(symbol):
    if symbol.startswith('_RINv10l1map_bulk16from_unique_rows'):
        return 'from_unique_rows'
    for name in ('from_iter', 'shrink_to', 'insertion_sort_shift_left', 'quicksort', 'drop_in_place', 'sort', 'drop'):
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    raise ValueError(symbol)


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
