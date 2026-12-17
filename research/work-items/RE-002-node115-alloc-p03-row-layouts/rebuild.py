#!/usr/bin/env python3
"""Rebuild library code for key and value layouts read from node #115 and compare it with the node.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-ops. Only the crate, the names and the size limits differ.
"""
from bisect import bisect_right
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
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=14alloc_p03_rows)', '', symbol))


def functions(directory):
    """Functions that mention this crate, without its own callers and without bodies that say too little."""
    out = {}
    for name, entry in scan(directory).items():
        if "14alloc_p03_rows" not in name or re.match(r"_R\w*?14alloc_p03_rows4call", name):
            continue
        if len(entry[0])-4*len(entry[1]) >= UNMASKED:
            out[name] = entry
    return out


def kind(symbol):
    """Name the function family; a method of `L1Map` itself gets the prefix `map_`."""
    if symbol.startswith('_RINv14alloc_p03_rows16from_unique_rows'):
        return 'from_unique_rows'
    own = re.match(r'_RNvMs\w*_Nt14alloc_p03_rows6l1_map.*E\d+([a-z_]+?)B\w*_$', symbol)
    if own:
        return 'map_'+own[1]
    for name in ('insertion_sort_shift_left', 'insert_recursing', 'insert_entry', 'bulk_steal_right', 'bulk_steal_left',
                 'bulk_push', 'binary_search_by', 'clone_subtree', 'drop_in_place', 'driftsort_main', 'quicksort',
                 'merge_tracking_child_edge', 'split_off', 'insert_mut', 'from_iter', 'shrink_to', 'wrap_copy', 'dying_next', 'into_vecdeque',
                 'try_fold', 'fold', 'remove_kv_tracking', 'remove_leaf_kv', 'remove', 'insert', 'sort', 'merge',
                 'grow', 'next_back', 'next', 'clone', 'drop'):
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    raise ValueError(symbol)


def discover(target, built):
    """The search of the rows packet with an index over the registered windows; the checks are unchanged."""
    from byte_progress import load_registry
    owned = sorted((w["start"], w["end"]) for w in load_registry(rows.ROOT)["windows"]
                   if w["target"] == "node115" and HERE.name not in w["evidence"])
    starts = [a for a, _ in owned]
    by_size = {}
    for start, row in target.fdes.items():
        i = bisect_right(starts, start)
        if not (i and owned[i-1][1] > start) and not (i < len(owned) and owned[i][0] < row["end"]):
            by_size.setdefault(row["end"]-start, []).append(start)
    found, rejected = {}, []
    for name in sorted(built):
        code, links = built[name][:2]
        masked = {i for r in links for i in range(r[0], r[0]+4)}
        if len(code)-len(masked) < len(code)//2:
            continue
        for start in by_size.get(len(code), []):
            body = target.body(start)
            if start in found or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
                continue
            try:
                compare(target, start, *rows.describe(built[name]))
            except (KeyError, ValueError) as error:
                rejected.append((hex(start), len(code), kind(name), str(error)[:160]))
                continue
            found[start] = name
    return found, [r for r in rejected if int(r[0], 16) not in found]


UNMASKED = 48
ops.HERE = rows.HERE = HERE
rows.MINIMUM = 64
ops.portable = rows.portable = portable
rows.functions, rows.kind, rows.discover = functions, kind, discover
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
