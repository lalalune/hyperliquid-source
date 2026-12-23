#!/usr/bin/env python3
"""Rebuild the info-api {Vec, Vec, Vec, f64} builder at #115 0x2b91db0 and compare it with node 115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the function from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)

The comparison (code outside relocation fields, exception table, one symbol per destination) is the one of
RE-001-node115-alt-l1map-rows; only the build, the object scan and the names differ.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('info_api_collect_builder_base', HERE.parent/'RE-001-node115-alt-l1map-rows/rebuild.py')
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
WANTED = ('_RNvMs0_Cs_24info_api_collect_builderNtB5_3Src5build',)


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=\d+info_api_collect_builder)', 'Cs_', symbol.removeprefix('.text.')))


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def functions(directory):
    """The wanted functions of the probe crate's own object, keyed by portable symbol."""
    found, objects = {}, []
    for path in sorted((Path(directory)/'release/deps').glob('info_api_collect_builder-*.info_api_collect_builder.*.rcgu.o')):
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or portable(name) not in WANTED:
                continue
            code = obj.content(section)[value:value+size]
            links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            found[portable(name)] = (code, links, obj.content(table) if table else b'', obj)
    return found


def kind(symbol):
    return 'build'


rows.HERE, rows.portable, rows.compile_probe = HERE, portable, compile_probe
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
