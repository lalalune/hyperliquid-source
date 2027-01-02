#!/usr/bin/env python3
"""Build the corrected debug harness and run the RE-002 data comparison over it (issue 3913).

Writes results.json. Needs rustc 1.95.0 (rustup toolchain 1.95.0); the captured node is only read.
"""
import json
import pickle
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work' / 'RE-004-node115-fees-data-objects'
RE002 = ROOT / 'research/work-items/RE-002-node115-data-objects'
TAG = 'fees-data-objects'
ORIGINAL = 'research/work-items/RE-001-node115-first-party-debug-wave1-census/main.rs'
FLAGS = ['--edition=2021', '--crate-name', 'fp_debug_w1', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
         '-C', 'lto=thin', '-C', 'codegen-units=16', '-C', 'save-temps']
OBJECTS = ['0x6468b98', '0x6483fe0', '0x6493610', '0x64aa3c8', '0x64503a0', '0x64526c0', '0x6452ba8',
           '0x6452bc8', '0x6468e00', '0x64690b0', '0x646a1c0', '0x646a1e0', '0x929d7c', '0x6407988']


def run(tag, source):
    build = WORK / tag / 'build'
    objs = WORK / tag / 'objects'
    for d in (build, objs):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    subprocess.run(['rustc', '+1.95.0', *FLAGS, str(source), '-o', str(build / 'fp')],
                   cwd=build, check=True)
    for f in sorted(build.glob('*.rcgu.o')):
        shutil.copy(f, objs / f.name)
    out = subprocess.run([sys.executable, '-B', 'compare.py', tag, str(objs)], cwd=RE002, check=True,
                         capture_output=True, text=True).stdout.strip().splitlines()[-1]
    print(out)
    d = pickle.loads((ROOT / 'work/RE-002-node115-data-objects/compare' / f'{tag}.pickle').read_bytes())
    ranges = {va: (size, row[0]) for (va, size), row in d['ranges'].items()}
    rows = {}
    for a in OBJECTS:
        size, verdict = ranges.get(int(a, 16), (None, 'not reached by a paired function'))
        rows[a] = {'size': size, 'verdict': verdict}
    fn = d['functions'].get(0x36ccc20)
    return {'summary': json.loads(out), 'objects': rows,
           'function_0x36ccc20': {'verdict': fn[0], 'raw_equal_bytes': fn[3], 'compiled_symbol': fn[4]} if fn else None}


def main():
    res = {'corrected': run(TAG, HERE / 'harness/main.rs'),
           'original': run(TAG + '-original', ROOT / ORIGINAL)}
    (HERE / 'results.json').write_text(json.dumps(res, indent=1, sort_keys=True) + '\n')
    for a in OBJECTS:
        print(a, res['corrected']['objects'][a]['verdict'], '| original:', res['original']['objects'][a]['verdict'])


if __name__ == '__main__':
    main()
