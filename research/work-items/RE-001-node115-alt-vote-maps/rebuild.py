#!/usr/bin/env python3
"""Rebuild maps keyed by governance vote actions and the destructors of those actions and compare them with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-vote-ordering, with its check of switch tables.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'vote_ordering_rebuild', HERE.parent/'RE-001-node115-alt-vote-ordering/rebuild.py')
ordering = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ordering)
ops, rows = ordering.ops, ordering.rows
FAMILIES = ('binary_search_by', 'insert_recursing', 'insert_entry', 'bulk_steal_right', 'bulk_steal_left', 'bulk_push', 'drop_in_place',
            'driftsort_main', 'from_iter', 'wrap_copy', 'dying_next', 'try_fold', 'smallsort', 'quicksort', 'merge',
            'shrink_to', 'remove', 'insert', 'grow', 'sort', 'next', 'drop')


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+vote_maps)', '', symbol))


def functions(directory):
    """Every distinct body of every function of this crate.

    Codegen units inline differently, so one symbol can have several bodies. They are told apart by `~2`, `~3`, ...
    in order of size and content, which does not depend on the build path.
    """
    bodies = {}
    objects = []
    for path in sorted((Path(directory)/'release/deps').glob('vote_maps_probe-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < rows.MINIMUM or '9vote_maps' not in name or '9vote_maps4call' in name:
                continue
            code = obj.content(section)[value:value+size]
            links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            table = obj.content(table) if table else b''
            bodies.setdefault(portable(name), {}).setdefault((size, code, table), (code, links, table, obj))
    return {name+(f'~{i+1}' if i else ''): found[key] for name, found in bodies.items()
            for i, key in enumerate(sorted(found))}


def kind(symbol):
    """Name the function family; a method of `L1Map` itself gets the prefix `map_`."""
    if symbol.startswith('_RINv9vote_maps16from_unique_rows') or '16from_unique_rows' in symbol.split('9vote_maps')[1][:20]:
        return 'from_unique_rows'
    own = re.match(r'_RNvMs\w*_Nt9vote_maps6l1_map.*E\d+([a-z_]+?)B\w*_(?:~\d+)?$', symbol)
    if own:
        return 'map_'+own[1]
    for name in FAMILIES:
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    raise ValueError(symbol)


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
