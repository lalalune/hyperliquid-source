#!/usr/bin/env python3
"""Rebuild `L1Map` construction for values that own a tree and compare it with node #115.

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
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=17l1map_tree_values)', '', symbol))


def functions(directory):
    """Functions that mention this crate; the binary also links the standard library's own objects."""
    return {name: entry for name, entry in scan(directory).items() if '17l1map_tree_values' in name}


def kind(symbol):
    """Name the function family; a method of `L1Map` itself gets the prefix `map_`."""
    if symbol.startswith('_RINv17l1map_tree_values16from_unique_rows'):
        return 'from_unique_rows'
    own = re.match(r'_RNvMs\w*_Nt17l1map_tree_values6l1_map.*E\d+([a-z_]+?)B\w*_$', symbol)
    if own:
        return 'map_'+own[1]
    for name in ('insertion_sort_shift_left', 'insert_recursing', 'insert_entry', 'bulk_steal_right', 'bulk_steal_left',
                 'bulk_push', 'binary_search_by', 'clone_subtree', 'drop_in_place', 'driftsort_main', 'quicksort',
                 'merge_tracking_child_edge', 'from_iter', 'shrink_to', 'wrap_copy', 'dying_next', 'into_vecdeque',
                 'try_fold', 'fold', 'remove_kv_tracking', 'remove_leaf_kv', 'remove', 'insert', 'sort', 'merge',
                 'grow', 'next', 'clone', 'drop'):
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    raise ValueError(symbol)


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
