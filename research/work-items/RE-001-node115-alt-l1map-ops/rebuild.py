#!/usr/bin/env python3
"""Rebuild the code behind `L1Map` removal, copies and destruction and compare it with node #115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-rows. Only the build, the object scan and the names differ.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_rows_rebuild', HERE.parent/'RE-001-node115-alt-l1map-rows/rebuild.py')
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+l1map_(?:operations|copies)_)', '', symbol))


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


def functions(directory):
    """Every compiled function whose copies have one body, as (code, relocations, exception table, constants)."""
    found, repeated = {}, set()
    for source in sorted((HERE/'src/bin').glob('*.rs')):
        objects = []
        for path in sorted((Path(directory)/'release/deps').glob(source.stem+'-*.o')):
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


def describe(entry):
    """As in the rows packet, but keep the copies of one function apart.

    rustc emits a small generic function once per codegen unit. The copies differ only in an `.llvm.N` suffix, which
    changes between builds, so the second copy that a body calls is labelled `#2`.
    """
    links = entry[1]
    code, out, table = describe_one(entry)
    copies = {}
    for row, (_, _, _, name) in zip(out, links, strict=True):
        name = name.removeprefix('.text.')
        if row['symbol'] == 'constant' or not name.startswith('_R'):
            continue
        base = portable(name)
        numbers = copies.setdefault(base, {})
        number = numbers.setdefault(name, len(numbers)+1)
        row['symbol'] = base+(f'#{number}' if number > 1 else '')
    return code, out, table


def kind(symbol):
    """Name the function family; a method of `L1Map` itself gets the prefix `map_`."""
    own = re.match(r'_RNvMs\w*_Nt\d+l1map_\w+?6l1_map.*E\d+([a-z_]+?)B\w*_$', symbol)
    if own:
        return 'map_'+own[1]
    for name in ('bulk_steal_right', 'bulk_push', 'clone_subtree', 'drop_in_place', 'from_iter', 'insert_entry',
                 'try_fold', 'fold', 'remove', 'clone', 'drop'):
        if re.search(rf'(?<!\d){len(name)}{name}', symbol):
            return name
    raise ValueError(symbol)


rows.HERE, rows.portable, rows.compile_probe = HERE, portable, compile_probe
describe_one = rows.describe
rows.functions, rows.describe, rows.kind = functions, describe, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
