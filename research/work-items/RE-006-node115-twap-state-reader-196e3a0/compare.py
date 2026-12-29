#!/usr/bin/env python3
"""compare.py OBJECTS [--write]: place every compiled function that equals an uncompared #115 FDE.

The masks, operand checks and saved format are those of RE-008-alt-state-decoders/census.py. This adds what it
does not do: when several compiled functions fit one address, the one whose direct callees agree with the
callees of #115 is taken, and the number of agreeing, different and external callees is recorded.
plan.json lists the addresses with their component. Lines go to standard output.
"""
import collections
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
spec = importlib.util.spec_from_file_location('census', ITEMS / 'RE-008-alt-state-decoders/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def masked(body, fields):
    out = bytearray(body)
    for o, *_ in fields:
        out[o:o + 4] = bytes(4)
    return bytes(out)


def callees(t, objs, index, obj, fn, start):
    """[equal outside relocations, different, not compiled here] over direct calls, and the different ones."""
    same = other = outside = 0
    lines = set()
    for off, kind, sym, addend in fn[2]:
        if kind not in C.PC or t.read(start + off - 1, 1) not in (b'\xe8', b'\xe9'):
            continue
        dest = start + off + 4 + int.from_bytes(t.read(start + off, 4), 'little', signed=True)
        if start <= dest < start + len(fn[1]):
            continue
        bodies = index.get(sym.name, []) if sym.name else \
            [f for f in obj.funcs if (f[3], f[4]) == (sym['st_shndx'], sym['st_value'] + addend + 4)]
        if not bodies:
            outside += 1
            continue
        hit = any(t.fde.get(dest) == dest + len(f[1]) and masked(t.read(dest, len(f[1])), f[2]) == masked(f[1], f[2])
                  for f in bodies)
        same, other = same + hit, other + (not hit)
        if not hit:
            lines.add((dest, t.fde.get(dest, dest) - dest, len(bodies[0][1]), bodies[0][0]))
    return [same, other, outside], sorted(lines)


def main(objdir, save):
    t = C.Target()
    plan = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
    want = {int(a, 16): (c, d) for a, c, d in plan['addresses']}
    for size in t.bylen:
        t.bylen[size] = [a for a in t.bylen[size] if a in want]
    objs = [C.Obj(p) for p in sorted(Path(objdir).glob('*.rcgu.o.rcgu.o'))]
    index = collections.defaultdict(list)
    found = collections.defaultdict(list)
    for obj in objs:
        for fn in obj.funcs:
            index[fn[0]].append(fn)
            if t.bylen.get(len(fn[1])) and all(k in C.PC + C.GOT for _, k, _, _ in fn[2]):
                key = masked(fn[1], fn[2])
                for a in t.bylen[len(fn[1])]:
                    if masked(t.read(a, len(key)), fn[2]) == key:
                        found[a].append((obj, fn))
    names = sorted({fn[0] for rows in found.values() for _, fn in rows})
    names = dict(zip(names, C.demangle(names)))
    pool, where, windows, missing = bytearray(), {}, [], []
    for a in sorted(want):
        good = []
        for obj, fn in found.get(a, ()):
            counts, bad, _ = C.operand_check(t, obj, fn, a)
            if bad:
                print(f'{a:#x} rejects {names[fn[0]][:160]}: {bad[:4]}')
                continue
            agree, lines = callees(t, objs, index, obj, fn, a)
            good.append(((agree[1], -agree[0]), names[fn[0]], obj, fn, counts, agree, lines))
        if not good:
            missing.append(a)
            print(f'{a:#x} {t.fde[a] - a} no compiled function fits')
            continue
        good.sort(key=lambda g: g[:2])
        rank, name, obj, fn, counts, agree, lines = good[0]
        others = sorted({g[1] for g in good} - {name})
        ties = sorted({g[1] for g in good if g[0] == rank} - {name})
        body, target = fn[1], t.read(a, len(fn[1]))
        r = C.byte_progress.compare(body, target, C.rows_for(fn))
        assert r['relocation_qualified']
        if body not in where:
            where[body] = len(pool)
            pool += body
        comp, dep = want[a]
        note = ''
        if agree[1]:
            note = f' [layout-equivalent stand-in types: {agree[1]} callee(s) differ]'
        elif ties:
            note = f' [{1 + len(ties)} compiled instances fit equally]'
        windows.append({'start': a, 'end': t.fde[a], 'component': comp, 'dependency': dep, 'symbol': name[:176 - len(note)] + note,
                        'offset': where[body], 'body_sha256': hashlib.sha256(body).hexdigest(),
                        'target_body_sha256': hashlib.sha256(target).hexdigest(),
                        'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
                        'callees': agree, 'other_fits': len(others), 'equally_good_fits': len(ties),
                        'relocations': [{k: v for k, v in q.items() if k != 'symbol'} for q in C.rows_for(fn)]})
        print(f'{a:#x} {len(body)} {len(fn[2])} fields {dict(sorted(counts.items()))} callees {agree} '
              f'fits {1 + len(others)} tied {len(ties)} {name[:220]}')
        for dest, theirs, ours, sym in lines:
            print(f'    callee {dest:#x} is {theirs} bytes, compiled {ours}: {C.demangle([sym])[0][:160]}')
    total = sum(w['end'] - w['start'] for w in windows)
    print('windows', len(windows), 'bytes', total, 'raw-equal', sum(w['raw_equal_bytes'] for w in windows),
          'bodies', len(where), 'missing', len(missing))
    if save:
        (HERE / 'bodies.bin').write_bytes(pool)
        (HERE / 'census.json').write_text(json.dumps(
            {'target_sha256': C.SHA, 'crate': plan['crate'], 'windows_total': len(windows), 'bytes_total': total,
             'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where),
             'windows': windows}, separators=(',', ':')) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main([x for x in sys.argv[1:] if x != '--write'][0], '--write' in sys.argv)
