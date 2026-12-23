#!/usr/bin/env python3
"""The state decoder census (RE-008-alt-state-decoders) on the two builds of this packet.

census.py --write DIR | --register | --verify [--rebuild DIR]     DIR is the output directory of build.sh
"""
import argparse, collections, hashlib, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as base  # noqa: E402

base.HERE = HERE


def objects(objdir, crate):
    """The driver's own post-ThinLTO units; `one` holds the first reader copy, `second` the second."""
    found = [p for d in ('one', 'second') for p in sorted((Path(objdir) / d / 'release/deps').glob(f'{crate}-*.{crate}.*-cgu.*.rcgu.o'))]
    assert found
    return found


def attribution(symbol, plan, text):
    """serde_json's generic record reader around a derived visitor: tagged as published crate code."""
    if 'deserialize_struct::<<hyperliquidity_json::Hyperliquidity as ' in symbol:
        return 'l1-shared', 'vendored-crates'
    return None, None


base.objects, base.attribution = objects, attribution


def callees(t, doc, objdir):
    """One level down: which directly called functions are themselves equal to the target function they stand for."""
    for d in ('one', 'second'):
        objs = [base.Obj(p) for p in objects(objdir, doc['crate']) if f'/{d}/' in str(p)]
        by_name = {f[0]: f for o in objs for f in o.funcs}
        for w in doc['windows']:
            if w['component'] != 'l1-shared':
                continue
            own = [(o, f) for o in objs for f in o.funcs if hashlib.sha256(f[1]).hexdigest() == w['body_sha256']]
            for o, f in own[:1]:
                at = {x[3:]: x for x in o.funcs}
                same, differ, seen = 0, [], set()
                for off, kind, sym, addend in f[2]:
                    if kind not in base.PC or t.read(w['start'] + off - 1, 1) != b'\xe8':
                        continue
                    dest = w['start'] + off + 4 + struct.unpack('<i', t.read(w['start'] + off, 4))[0]
                    ref = o.referent(sym, addend + 4)
                    g = by_name.get(sym.name) or (at.get(ref[:2]) if ref else None)
                    if dest in seen or g is None or dest not in t.fde:
                        continue
                    seen.add(dest)
                    n = t.fde[dest] - dest
                    hide = {x[0] + i for x in g[2] for i in range(4)}
                    if len(g[1]) == n and all(i in hide or x == y for i, (x, y) in enumerate(zip(g[1], t.read(dest, n)))):
                        same += 1
                    else:
                        differ.append(f'{dest:#x} {n}/{len(g[1])}')
                print(f"{w['start']:#x} driver callees equal {same}, different (target/compiled bytes): {', '.join(differ) or 'none'}")


def verify(rebuild):
    doc = base.verify(rebuild)
    t = base.Target()
    if rebuild:
        callees(t, doc, rebuild)
    for w in doc['windows']:
        a, n = w['start'], w['end'] - w['start']
        kinds = collections.Counter((r['type'], r['addend']) for r in w['relocations'])
        print(f"{a:#x} {n} raw {w['raw_equal_bytes']} fields {len(w['relocations'])} types {dict(sorted(kinds.items()))} operands {w['operands']}")
        print('  other functions of this length', sum(e - s == n for s, e in t.fde.items()) - 1)
    return doc


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='DIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='DIR')
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
