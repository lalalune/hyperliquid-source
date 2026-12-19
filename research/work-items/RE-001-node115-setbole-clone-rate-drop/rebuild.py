#!/usr/bin/env python3
"""Rebuild the derived `Clone` of the governance vote actions with two extra users of drop_in_place::<RateCurve>
and compare it with node #115 (finds the 2,222-byte SetBole::clone copies).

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
FAMILIES = ('clone_subtree', 'clone_try_fold', 'map_fold', 'drop_in_place', 'bulk_push', 'clone', 'drop')


def portable(symbol):
    return ordering.strip_crates(symbol, 'vote_clones|base_types')


def functions(directory):
    """Every distinct body of every function of this crate.

    Codegen units inline differently, so one symbol can have several bodies. They are told apart by `~2`, `~3`, ...
    in order of size and content, which does not depend on the build path.
    """
    bodies = {}
    objects = []
    for path in sorted((Path(directory)/'release/deps').glob('vote_clones_probe-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < rows.MINIMUM or '11vote_clones' not in name or '11vote_clones4call' in name:
                continue
            code = obj.content(section)[value:value+size]
            links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            table = obj.content(table) if table else b''
            bodies.setdefault(portable(name), {}).setdefault((size, code, table), (code, links, table, obj))
    return {name+(f'~{i+1}' if i else ''): found[key] for name, found in bodies.items()
            for i, key in enumerate(sorted(found))}


def kind(symbol):
    """Name the function family."""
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
