#!/usr/bin/env python3
"""Rebuild alloc B-tree insertion, VacantEntry::insert_entry and Vec drop code in two builds, and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile both builds with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions
  --compare-builds DIR   print for every recorded window which of the two builds in DIR equals it

The comparison is the one of RE-001-node115-alt-l1map-ops. Only the crate, the names and the second build differ.
Every symbol in records.json starts with the name of the build that emitted it.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
# The library, and the probe binary that names functions whose types all come from the standard library.
CRATE = re.compile(r'(?:18btree_owned_values|24btree_owned_values_probe)')
FAMILY = re.compile(r'(?<!\d)(?:16(?=insert_recursing)|9(?=bulk_push)|12(?=insert_entry)|4(?=drop)|18(?=remove_kv_tracking)|14(?=remove_leaf_kv))(insert_recursing|bulk_push|insert_entry|drop|remove_kv_tracking|remove_leaf_kv)(?!_)')
# `limit70` lowers one LLVM ThinLTO threshold (the default is 100). It is not a setting known from the node.
BUILDS = {'default': '', 'limit70': ' -Cllvm-args=-import-instr-limit=70'}


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=(?:18btree_owned_values|24btree_owned_values_probe))', '', symbol))


def compile_probe(directory):
    for name, extra in BUILDS.items():
        env = {**os.environ, 'CARGO_TARGET_DIR': str(directory/name),
               'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'+extra}
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


def scan(directory):
    """Every compiled function of this crate in one build, with every distinct body kept.

    The shared scan of the ops packet drops a name that has two different bodies in two codegen units. Here the second
    and later bodies are kept under `name#2`, `name#3`, ordered by length and then by bytes.
    """
    bodies, objects = {}, []
    for source in sorted((HERE/'src/bin').glob('*.rs')):
        for path in sorted((Path(directory)/'release/deps').glob(source.stem+'-*.o')):
            if path.read_bytes()[:4] != b'\x7fELF':
                continue
            obj = rows.insert.Object(path)
            obj.others = objects
            objects.append(obj)
            for name, kind, section, value, size in obj.symbols:
                if kind != 2 or not section or size < rows.MINIMUM or not CRATE.search(name) or not FAMILY.search(name):
                    continue
                code = obj.content(section)[value:value+size]
                links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
                table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
                bodies.setdefault(portable(name), {}).setdefault(code, (code, links, obj.content(table) if table else b'', obj))
    found = {}
    for name, entries in bodies.items():
        for i, code in enumerate(sorted(entries, key=lambda c: (len(c), c))):
            found[name+(f'#{i+1}' if i else '')] = entries[code]
    return found


def functions(directory):
    """The two tree functions for this crate's types, from both builds."""
    return {f'{build}/{name}': entry for build in BUILDS for name, entry in scan(Path(directory)/build).items()}


def kind(symbol):
    return FAMILY.search(symbol)[1]


def compare_builds(directory):
    """Say for each window how the same source function looks in each build."""
    target, built = insert.Target(), functions(directory)
    report = json.loads((HERE/'records.json').read_bytes())
    for record in report['records']:
        symbol = report['functions'][record['function']]['symbol'].split('/', 1)[1]
        row = []
        for build in BUILDS:
            try:
                compare(target, record['start'], *rows.describe(built[f'{build}/{symbol}']))
                row.append(f'{build} equal')
            except ValueError:
                row.append(f'{build} differs ({len(built[f"{build}/{symbol}"][0])} bytes)')
        print(hex(record['start']), record['end']-record['start'], kind(symbol), *row, sep='  ')


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.compile_probe, rows.functions, rows.kind = compile_probe, functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    if '--compare-builds' in sys.argv:
        compare_builds(Path(sys.argv[-1]))
    else:
        rows.main()
