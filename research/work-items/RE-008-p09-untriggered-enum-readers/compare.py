#!/usr/bin/env python3
'''Compare this packet with #115 for the functions named in plan.json "select".

compare.py OBJDIR            print one line per selected function and write bodies.bin and census.json
compare.py --check OBJDIR    print the lines only

The comparison, the operand checks and the output format are those of
RE-008-alt-state-decoders/census.py. This wrapper only limits the target functions to the
selected ones and also reports the selected functions that another packet registered first.
'''
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', HERE.parent / 'RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


INDEX = {}


def callees(t, obj, fn, start, crate, objdir):
    """Compare every directly called harness function with the function #115 calls at the same place.

    Returns [equal outside relocations, different, defined in another crate] and one line per
    different callee.
    """
    if not INDEX:
        for path in census.objects(objdir, crate):
            for f in census.Obj(path).funcs:
                INDEX.setdefault(f[0], []).append(f)
    same = other = outside = 0
    lines = set()
    for off, kind, sym, addend in fn[2]:
        if kind not in census.PC or t.read(start + off - 1, 1) not in (bytes([0xe8]), bytes([0xe9])):
            continue
        dest = start + off + 4 + int.from_bytes(t.read(start + off, 4), "little", signed=True)
        if start <= dest < start + len(fn[1]):
            continue
        if sym.name:
            bodies = INDEX.get(sym.name, [])
        else:
            place = (sym["st_shndx"], sym["st_value"] + addend + 4)
            bodies = [f for f in obj.funcs if (f[3], f[4]) == place]
        if not bodies:
            outside += 1
            continue
        hit = False
        for f in bodies:
            if t.fde.get(dest) == dest + len(f[1]):
                have, want = bytearray(t.read(dest, len(f[1]))), bytearray(f[1])
                for o, *_ in f[2]:
                    have[o:o + 4] = want[o:o + 4] = bytes(4)
                hit = hit or have == want
        same, other = same + hit, other + (not hit)
        if not hit:
            size = t.fde[dest] - dest if dest in t.fde else None
            lines.add((hex(dest), size, len(bodies[0][1]), census.demangle([bodies[0][0]])[0][:200]))
    return [same, other, outside], sorted(lines)


def main(objdir, save):
    census.HERE = HERE
    plan = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
    select = {int(a, 16): name for name, rows in plan['select'].items() for a in rows}
    t = census.Target()
    taken = census.occupied()
    every = census.candidates
    cache = {}

    def chosen(target, where, crate):
        if where not in cache:
            for size in target.bylen:
                target.bylen[size] = [a for a in target.bylen[size] if a in select]
            cache[where] = every(target, where, crate)
        return cache[where]

    found = chosen(t, objdir, plan['crate'])
    for a in sorted(select):
        good, agree, lines = [], None, []
        for obj, fn in found.get(a, ()):
            counts, bad, _ = census.operand_check(t, obj, fn, a)
            good.append((len(bad), len(fn[2]), dict(sorted(counts.items()))))
            if not bad and agree is None:
                agree, lines = callees(t, obj, fn, a, plan["crate"], objdir)
        best = min(good, key=lambda g: g[0], default=None)
        state = 'registered by another packet' if taken(a, t.fde[a]) else 'open'
        print(hex(a), t.fde[a] - a, select[a], state,
              'no equal body' if best is None else f'equal outside {best[1]} fields, {best[0]} fields disagree, {best[2]}, callees equal/different/elsewhere {agree}')
        for dest, size, ours, name in lines:
            print(f"    callee {dest} has {size} bytes in #115 and {ours} here: {name}")
    if save:
        census.candidates = chosen
        census.write(objdir)


if __name__ == '__main__':
    args = [x for x in sys.argv[1:] if x != '--check']
    main(args[0], '--check' not in sys.argv)
