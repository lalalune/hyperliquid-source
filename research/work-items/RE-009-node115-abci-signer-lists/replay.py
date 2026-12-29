#!/usr/bin/env python3
"""Build the harness and compare the #115 functions of plan.json.

replay.py --build DIR | --write DIR | --verify [--rebuild DIR] | --register
Comparison, operand checks and registration are those of RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, importlib.util, json, os, struct, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))


def census():
    spec = importlib.util.spec_from_file_location(
        'alt_state_decoders_census', HERE.parent / 'RE-008-alt-state-decoders/census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = HERE
    targets, every = {int(x, 16) for x in PLAN['targets']}, mod.candidates
    mod.objects = lambda root, crate: [Path(p) for c in PLAN['configs'] for p in sorted(
        glob.glob(f'{root}/{c}/release/deps/{crate}-*.{crate}.*.rcgu.o'))]
    mod.candidates = lambda t, root, crate: {a: v for a, v in every(t, root, crate).items() if a in targets}
    return mod


def build(root):
    env = dict(os.environ, RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0', CARGO_INCREMENTAL='0')
    for c in PLAN['configs']:
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--features', f'main_stub/{c}',
                        '--target-dir', str(Path(root).resolve() / c)], cwd=HERE / 'harness', env=env, check=True)


def callees(m, root):
    """Compare every direct callee our build defines with the function #115 calls at the same place."""
    t, doc = m.Target(), json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    every = {}
    for p in m.objects(root, PLAN['crate']):
        o = m.Obj(p)
        config = str(p).split('/release/')[0].rsplit('/', 1)[1]
        for f in o.funcs:
            every.setdefault((config, f[0]), (o, f))
    for w in doc['windows']:
        found = m.candidates(t, root, PLAN['crate'])[w['start']]
        fn = next(f for _, f in found if len(f[1]) == w['end'] - w['start'])
        config = next(c for (c, n), (o, f) in every.items() if f[1] == fn[1])
        print(hex(w['start']), w['end'] - w['start'], config)
        for off, kind, sym, _ in fn[2]:
            at = w['start'] + off
            if kind == 2 or t.read(at - 1, 1) != b'\xe8':
                continue
            to = at + 4 + struct.unpack('<i', t.read(at, 4))[0]
            ours = every.get((config, sym.name))
            n = t.fde.get(to, to) - to
            if ours is None:
                print(f'  +{off:#x} {to:#x} {n} external {sym.name[:60]}')
                continue
            body, rel = ours[1][1], ours[1][2]
            mask = {o + i for o, *_ in rel for i in range(4)}
            same = len(body) == n and all(i in mask or a == b for i, (a, b) in enumerate(zip(body, t.read(to, n))))
            print(f'  +{off:#x} {to:#x} {n} ours {len(body)}', 'equal outside relocations' if same else 'different')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build', metavar='DIR')
    p.add_argument('--write', metavar='DIR')
    p.add_argument('--callees', metavar='DIR')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='DIR')
    p.add_argument('--register', action='store_true')
    a = p.parse_args()
    if a.build:
        build(a.build)
    m = census()
    if a.write:
        m.write(a.write)
    if a.callees:
        callees(m, a.callees)
    if a.register:
        m.register()
    if a.verify:
        d = m.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
