#!/usr/bin/env python3
"""Build the OrderBuilderInfo / SubBuilder Debug harness and run RE-002's data comparison on it (issue 3913).

Two builds: 'split' (Addr in its own rlib, as the node's GOT load requires) and 'single' (control, one crate).
Writes results.json. Needs rustc 1.95.0 (rustup toolchain 1.95.0). The captured node is only read.
"""
import json
import pickle
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
WORK = ROOT / 'work' / 'RE-004-node115-fees-builder-vtables'
RE002 = ROOT / 'research/work-items/RE-002-node115-data-objects'
FLAGS = ['--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'lto=thin', '-C', 'codegen-units=16']
VTABLES = ['0x64503a0', '0x64526c0', '0x6452ba8', '0x6452bc8']
FUNCTIONS = ['0x2d48450', '0x2d48b00', '0x4301aa0', '0x2e21fb0', '0x2c7c7e0', '0x22f4a30']


def rustc(args, cwd):
    subprocess.run(['rustc', '+1.95.0', *FLAGS, *args], cwd=cwd, check=True)


def run(tag):
    build = WORK / tag / 'build'
    objs = WORK / tag / 'objects'
    for d in (build, objs):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    if tag == 'split':
        rustc(['--crate-type=rlib', '--crate-name', 'addr', str(HERE / 'harness/addr.rs')], build)
        rustc(['--crate-name', 'fp_debug_bo', '-C', 'save-temps', '-L', '.', '--extern', 'addr=libaddr.rlib',
               str(HERE / 'harness/main.rs'), '-o', 'fp'], build)
    else:
        rustc(['--crate-name', 'fp_debug_bo', '-C', 'save-temps', str(HERE / 'harness/single.rs'), '-o', 'fp'], build)
    for f in sorted(build.glob('*.rcgu.o')):
        shutil.copy(f, objs / f.name)
    name = 'fees-builder-vtables-' + tag
    out = subprocess.run([sys.executable, '-B', 'compare.py', name, str(objs)], cwd=RE002, check=True,
                         capture_output=True, text=True).stdout.strip().splitlines()[-1]
    print(out)
    d = pickle.loads((ROOT / 'work/RE-002-node115-data-objects/compare' / f'{name}.pickle').read_bytes())
    ranges = {va: (size, row[0]) for (va, size), row in d['ranges'].items()}
    objects = {}
    for a in VTABLES:
        size, verdict = ranges.get(int(a, 16), (None, 'not reached by a paired function'))
        objects[a] = {'size': size, 'verdict': verdict}
    functions = {}
    for a in FUNCTIONS:
        fn = d['functions'].get(int(a, 16))
        functions[a] = ({'verdict': fn[0], 'raw_equal_bytes': fn[3], 'compiled_symbol': fn[4]} if fn
                        else {'verdict': 'not paired'})
    return {'summary': json.loads(out), 'objects': objects, 'functions': functions}


def main():
    res = {tag: run(tag) for tag in ('split', 'single')}
    (HERE / 'results.json').write_text(json.dumps(res, indent=1, sort_keys=True) + chr(10))
    for a in VTABLES:
        print(a, res['split']['objects'][a]['verdict'], '| single crate:', res['single']['objects'][a]['verdict'])
    for a in FUNCTIONS:
        print(a, res['split']['functions'][a]['verdict'], '| single crate:', res['single']['functions'][a]['verdict'])


if __name__ == '__main__':
    main()
