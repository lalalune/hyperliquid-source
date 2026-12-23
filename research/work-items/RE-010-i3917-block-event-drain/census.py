#!/usr/bin/env python3
"""census.py of RE-010-alt-trading-state-json-decoders (operand checks, registration) run on the block event recorders.

Besides its checks, the callees must correspond one to one: each harness callee always lands on the same target function, and
no two harness callees share one. census.py --write OBJDIR | --register | --verify [--rebuild OBJDIR] | --callees OBJDIR
"""
import argparse, importlib.util, json, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('block_drain_census', HERE.parent / 'RE-010-alt-trading-state-json-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE


def attribution(symbol, plan, text):
    return next(((r['component'], r.get('dependency')) for r in plan['records'] if r['symbol'] == symbol), (None, None))


census.attribution = attribution


def callees(objdir):
    """[(function start, target address, harness callee)] for every direct call and GOT load, one to one in each function"""
    t, plan = census.Target(), json.loads((HERE / 'plan.json').read_text())
    symbols, rows = {r['symbol'] for r in plan['records']}, []
    for start, found in sorted(census.candidates(t, objdir, plan['crate']).items()):
        found = [fn for _, fn in found if census.demangle([fn[0]])[0] in symbols]
        for fn in found[:1]:
            out = {}
            for off, kind, sym, addend in fn[2]:
                dest = start + off + struct.unpack('<i', t.read(start + off, 4))[0] - addend
                if kind in census.GOT:
                    dest = t.rel.get(dest, dest)
                elif t.read(start + off - 1, 1) != b'\xe8':
                    continue
                out.setdefault(sym.name or f"section {sym['st_shndx']}{addend:+}", set()).add(dest)
            assert out and all(len(v) == 1 for v in out.values()), 'a callee has two targets'
            one = {k: next(iter(v)) for k, v in out.items()}
            assert len(set(one.values())) == len(one), 'two callees share a target'
            rows += sorted((start, a, n) for n, a in zip(census.demangle(list(one)), one.values()))
    return rows


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    p.add_argument('--callees', metavar='OBJDIR')
    a = p.parse_args()
    if a.callees:
        for start, address, name in callees(a.callees):
            print(f'{start:#x} {address:#x} {name}')
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
