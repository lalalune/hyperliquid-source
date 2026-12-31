#!/usr/bin/env python3
"""Build the harness configurations of plan.json and compare only the #115 functions plan.json lists.

replay.py --build DIR            offline release build of the configuration below DIR
replay.py --write DIR            compare, write bodies.bin and census.json
replay.py --verify [--rebuild DIR]
replay.py --register
Comparison, operand checks and registration are those of RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, importlib.util, json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'RE-008-alt-state-decoders/census.py'
PLAN = json.loads((HERE / 'plan.json').read_text())


def census():
    spec = importlib.util.spec_from_file_location('alt_state_decoders_census', TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = HERE
    targets, every = {int(x, 16) for x in PLAN['targets']}, mod.candidates
    mod.objects = lambda root, crate: [Path(p) for c in PLAN['configs'] for p in sorted(
        glob.glob(f'{root}/{c["name"]}/x86_64-unknown-linux-gnu/release/deps/{crate}_bin-*.{crate}-*.rcgu.o.rcgu.o'))]
    mod.candidates = lambda t, root, crate: {a: v for a, v in every(t, root, crate).items() if a in targets}
    return mod


def build(root):
    env = dict(os.environ, RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true', CARGO_INCREMENTAL='0')
    for c in PLAN['configs']:
        cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
               '--target', 'x86_64-unknown-linux-gnu', '--manifest-path', str(HERE / 'harness/Cargo.toml'), '--target-dir', f'{root}/{c["name"]}']
        if c['features']:
            cmd += ['--features', ','.join(c['features'])]
        subprocess.run(cmd, env=env, check=True, stderr=subprocess.DEVNULL)
        print('built', c['name'], 'features', c['features'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build', metavar='DIR')
    p.add_argument('--write', metavar='DIR')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='DIR')
    p.add_argument('--register', action='store_true')
    a = p.parse_args()
    if a.build:
        build(a.build)
    m = census()
    if a.write:
        m.write(a.write)
    if a.register:
        m.register()
    if a.verify:
        d = m.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal', flush=True)
