#!/usr/bin/env python3
"""Rebuild B-tree removal, splitting and bulk building for the layouts in src/ and compare with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile both builds with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions
  --compare-builds DIR   print for every recorded window which of the two builds in DIR equals it

The comparison is the one of RE-002-node115-alloc-p04-btree-values. Only the crate, the names and the builds differ.
The two builds have the same source and flags and another number of codegen units.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('btree_values_rebuild', HERE.parent/'RE-002-node115-alloc-p04-btree-values/rebuild.py')
values = importlib.util.module_from_spec(spec)
spec.loader.exec_module(values)
OWN = r'(?:17btree_row_layouts|16btree_rows_(?:large|trees)|18btree_rows_reports|15btree_rows_maps)'
FAMILIES = ('bulk_push', 'split_off', 'remove_leaf_kv')


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(rf'Cs[0-9A-Za-z]+_(?={OWN})', '', symbol))


def compile_probe(directory):
    for name, units in values.BUILDS.items():
        env = {**os.environ, 'CARGO_TARGET_DIR': str(directory/name), 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': units,
               'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'}
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


values.BUILDS = {'units256': '256', 'units4': '4'}
values.CRATE = re.compile(OWN)
values.FAMILY = re.compile('(?<![0-9])(?:'+'|'.join(f'{len(n)}(?={n})' for n in FAMILIES)+')('+'|'.join(FAMILIES)+')(?!_)')
values.HERE = values.ops.HERE = values.rows.HERE = HERE
values.portable = values.ops.portable = values.rows.portable = portable
values.rows.compile_probe = compile_probe
insert, run, compare, kind = values.insert, values.run, values.compare, values.kind

if __name__ == '__main__':
    if '--compare-builds' in sys.argv:
        values.compare_builds(Path(sys.argv[-1]))
    else:
        values.rows.main()
