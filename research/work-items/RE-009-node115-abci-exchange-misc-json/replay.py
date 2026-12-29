#!/usr/bin/env python3
"""Build the staged harness twice over and compare only the #115 functions plan.json lists.

replay.py --build DIR             offline release build of every configuration below DIR
replay.py --write DIR             compare, write bodies.bin and census.json
replay.py --verify [--rebuild DIR]
replay.py --control DIR           what the configurations without the by-value uses match
replay.py --callees               the function each call of a window reaches in #115 and its registered label
replay.py --register
Comparison, operand checks and registration are those of RE-008-alt-state-decoders/census.py.
"""
import argparse, bisect, glob, importlib.util, json, os, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'RE-008-alt-state-decoders/census.py'
PLAN = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
sys.path.insert(0, str(HERE))
from harness import stage  # noqa: E402


def census(configs=PLAN['configs']):
    spec = importlib.util.spec_from_file_location('alt_state_decoders_census', TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = HERE
    targets, every = {int(x, 16) for x in PLAN['targets']}, mod.candidates
    mod.objects = lambda root, crate: [Path(p) for c in configs for p in sorted(
        glob.glob(f'{root}/{c["name"]}/release/deps/{crate}_bin-*.{crate}-*.rcgu.o.rcgu.o')
        + glob.glob(f'{root}/{c["name"]}/release/deps/{crate}_bin-*.{crate}.*.rcgu.o.rcgu.o'))]
    mod.candidates = lambda t, root, crate: {a: v for a, v in every(t, root, crate).items() if a in targets}
    return mod


def build(root):
    root = Path(root).resolve()
    env = dict(os.environ, RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0', CARGO_INCREMENTAL='0')
    for c in PLAN['configs'] + PLAN['controls']:
        top = stage(root / 'harness')
        cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
               '--manifest-path', str(top), '--target-dir', f'{root}/{c["name"]}']
        cmd += ['--no-default-features', '--features', ','.join(c['features'])]
        # The harness only declares the prefixed jemalloc entry points, so the final link of the binary fails; the
        # objects of the ThinLTO back end, which are what is compared, are complete before it.
        log = subprocess.run(cmd, env=env, check=False, stderr=subprocess.PIPE, text=True).stderr
        objects = glob.glob(f'{root}/{c["name"]}/release/deps/{PLAN["crate"]}_bin-*.rcgu.o.rcgu.o')
        if not objects or 'error[' in log or ('error: ' in log and 'linking with' not in log):
            raise SystemExit(log[-4000:])
        print('built', c['name'], 'features', ' '.join(c['features']))


def callees(m):
    t, doc = m.Target(), json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    windows = sorted((w['start'], w['end'], w['label']) for w in m.byte_progress.load_registry(m.ROOT)['windows']
                     if w.get('target') == 'node115')
    starts = [w[0] for w in windows]
    for w in doc['windows']:
        seen = {}
        for r in w['relocations']:
            at = w['start'] + r['offset']
            if r['type'] == 2 or t.read(at - 1, 1) not in (b'\xe8', b'\xe9'):
                continue
            to = at + 4 + struct.unpack('<i', t.read(at, 4))[0]
            seen[to] = seen.get(to, 0) + 1
        print(hex(w['start']), w['end'] - w['start'], w['symbol'][:150])
        for to in sorted(seen):
            i = bisect.bisect_right(starts, to) - 1
            label = windows[i][2] if i >= 0 and windows[i][0] == to else 'no window'
            print(f'  {seen[to]:2} {to:#x} {label[:150]}')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build', metavar='DIR')
    p.add_argument('--write', metavar='DIR')
    p.add_argument('--control', metavar='DIR')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='DIR')
    p.add_argument('--callees', action='store_true')
    p.add_argument('--register', action='store_true')
    a = p.parse_args()
    if a.build:
        build(a.build)
    m = census()
    if a.write:
        m.write(a.write)
    if a.control:
        n = census(PLAN['controls'])
        t = n.Target()
        found = n.candidates(t, a.control, PLAN['crate'])
        print('control builds without the by-value uses match', [hex(x) for x in sorted(found)])
    if a.register:
        m.register()
    if a.verify:
        d = m.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
    if a.callees:
        callees(m)
