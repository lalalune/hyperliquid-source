#!/usr/bin/env python3
"""Rebuild `BTreeMap` code for values that own heap data, in two builds, and compare it with node #115.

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
scan = ops.functions
CRATE = '18btree_owned_values'
FAMILY = re.compile(r'(?<!\d)(?:16(?=insert_recursing)|9(?=bulk_push))(insert_recursing|bulk_push)')
# `limit70` lowers one LLVM ThinLTO threshold (the default is 100). It is not a setting known from the node.
BUILDS = {'default': '', 'limit70': ' -Cllvm-args=-import-instr-limit=70'}


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(rf'Cs[0-9A-Za-z]+_(?={CRATE})', '', symbol))


def compile_probe(directory):
    for name, extra in BUILDS.items():
        env = {**os.environ, 'CARGO_TARGET_DIR': str(directory/name),
               'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'+extra}
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


def functions(directory):
    """The two tree functions for this crate's types, from both builds."""
    return {f'{build}/{name}': entry for build in BUILDS for name, entry in scan(Path(directory)/build).items()
            if CRATE in name and FAMILY.search(name)}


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
