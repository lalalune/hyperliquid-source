#!/usr/bin/env python3
"""Rebuild eight more row-copy closures of VecDeque::clone (rows with Result fields, L1Maps and a Vec) and compare them with node 115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-rows. The build, the object scan and the names differ: each
probe crate has its own codegen-unit count, so a function is labelled with the crate that emitted it.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('row_clones_result_rows_base', HERE.parent/'RE-001-node115-alt-l1map-rows/rebuild.py')
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
FAMILIES = ('clone_subtree', 'drop_in_place', 'try_fold', 'call_mut', 'call_once', 'spec_extend', 'clone', 'drop')


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+l1map_rows_)', '', symbol.removeprefix('.text.')))


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def functions(directory):
    """Every compiled function whose copies in one crate have one body, keyed by crate and symbol."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory)/'release/deps').glob('*l1map_rows_*.rcgu.o.rcgu.o')):
        crate = re.search(r'l1map_rows_([a-z]+)', path.name)[1]
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < rows.MINIMUM:
                continue
            code = obj.content(section)[value:value+size]
            links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            key = f'{crate}:{portable(name)}'
            if found.get(key, (code,))[0] != code:
                repeated.add(key)
            found.setdefault(key, (code, links, obj.content(table) if table else b'', obj))
    return {k: v for k, v in found.items() if k not in repeated}


def kind(symbol):
    """Name the generic function family: _RNv paths end with the method, _RINv paths put type arguments after it."""
    hits = [(m.start(), n) for n in FAMILIES for m in re.finditer(rf'(?<!\d){len(n)}{n}(?![a-z_])', symbol)]
    if not hits:
        raise ValueError(symbol)
    if any(n == 'clone_subtree' for _, n in hits):
        return 'clone_subtree'
    return (max if symbol.split(':')[1].startswith('_RNv') else min)(hits)[1]


rows.HERE, rows.portable, rows.compile_probe = HERE, portable, compile_probe
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
