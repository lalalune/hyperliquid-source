#!/usr/bin/env python3
"""Build, select, register and recheck alloy LogData MessagePack writers of node #115 (RE-011 harness with alloy_primitives::Log).

run.py --build OUT                     build harness/ once per codegen-unit count in plan.json (OUT/cgu-N)
run.py --write DIR [DIR ...]           select uncovered windows from the post-ThinLTO objects of those builds
run.py --register                      add the saved windows to the registry
run.py --verify [--rebuild DIR ...]    recheck the saved packet, optionally against fresh objects
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'RE-008-alt-state-decoders/census.py'
spec = importlib.util.spec_from_file_location('logdata_rmp_census', TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
PLAN = json.loads((HERE / 'plan.json').read_text())
single = census.candidates
hit = census.occupied()


def objects(objdir, crate):
    """Every object of the bin (the dependency instances live in the objects of their own crates)."""
    return [Path(p) for p in sorted(census.glob.glob(f'{objdir}/{crate}_bin-*.rcgu.o.rcgu.o'))]


census.objects = objects


def attribution(symbol, plan, text):
    """Record writers are evm; generic instances are vendored-crate code; stand-in types are never credited."""
    if re.search(plan['stand_ins'], symbol):
        return None, None
    m = re.match(r'<' + plan['crate'] + r'::evm::m_[a-z0-9]+::(\w+) as serde_core::ser::Serialize>::serialize::<', symbol)
    if m:
        item = next((r for r in plan['records'] if r['type'] == m.group(1)), None)
        if item and any(n.encode() in x for n in item['names'] for x in text):
            return item['component'], None
        return None, None
    if re.match(r'<*(const_hex|alloy_primitives|rmp_serde|rmp|serde_json|serde_core)::', symbol):
        return 'foundation', 'vendored-crates'
    return None, None


census.attribution = attribution


def helper_texts(t, fn, start, inner=census.helper_texts):
    """Also the #115 body itself: rmp writers to an owned Vec store short keys as instruction immediates."""
    return inner(t, fn, start) + [b'body ' + t.read(start, len(fn[1]))]


census.helper_texts = helper_texts


def candidates(t, objdirs, crate):
    found = {}
    for d in objdirs:
        for a, rows in single(t, d, crate).items():
            if not hit(a, t.fde[a]):
                found.setdefault(a, []).extend(rows)
    return found


census.candidates = candidates


def build(out):
    for n in PLAN['codegen_units']:
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(out) / f'cgu-{n}'),
                   RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked',
                        '--config', f'profile.release.package.{PLAN["crate"]}.codegen-units={n}'],
                       cwd=HERE / 'harness', env=env, check=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build')
    p.add_argument('--write', nargs='+')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', nargs='+')
    a = p.parse_args()
    if a.build:
        build(a.build)
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
