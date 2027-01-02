"""Bind the global vote constructor reached by the unit tracker to node #115."""
import sys
from pathlib import Path
import importlib.util

BASE = Path('research/work-items')
PACKET = BASE/'RE-001-node115-foundation-vote-collector-cfg'
spec = importlib.util.spec_from_file_location('collector', PACKET/'compare.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
sys.path.insert(0, str(BASE/'RE-001-node115-vote-row-bindings-27d25c0'))
# The two packets use different local modules named replay.
sys.modules.pop("replay")
from verify import helper, resolve, edge

g.A = 0x2d9b800
g.TABLES = [(0x615474, 113), (0x615638, 18), (0x615680, 6)]


def check(t, imports, frame, root):
    body, seen, calls, pairs, lsda = g.compare(t, imports, frame, root)
    units = []
    public = {}
    for path in sorted((root/'x86_64-unknown-linux-gnu/release/deps').glob('vote_maps_probe-*.vote_maps-*.rcgu.o')):
        o = g.census.Obj(path)
        units.append(o)
        for fn in o.funcs:
            public.setdefault(fn[0], []).append((o, fn))
    [(obj, fn)] = [(o, f) for o in units for f in o.funcs if f[1] == body]
    resolved = {}
    for x, k, sym, add in fn[2]:
        if k == 2:
            continue
        name = g.census.demangle([sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')])[0]
        dest = calls[name]
        if dest in (0x64df9f8, 0x64df4a0, 0x64df4c0, 0x63f0a50):
            continue
        if k == 9:
            dest = t.rel[dest]
        if dest in resolved:
            continue
        if sym['st_shndx'] == 'SHN_UNDEF':
            [(unit, child)] = public[sym.name]
        else:
            unit, child = resolve(obj, sym, {})
        if not (g.census.demangle([child[0]])[0] == name):
            raise AssertionError()
        outcome = helper(t, unit, child, dest)
        print(hex(dest),outcome)
        resolved[dest] = outcome
    if not ({d for d, h in resolved.items() if h['status'] == 'qualified'} == {
        0x23aaa10, 0x24d7b60, 0x26cf250, 0x2e46e50, 0x24e6b20,
        0x2e33410, 0x2e35bf0, 0x37027b0, 0x2df04a0,
    }):
        raise AssertionError()
    if not (len(resolved) == 26):
        raise AssertionError()
    print('helper totals',len(resolved),sum(h['status']=='qualified' for h in resolved.values()))
    return body, seen, calls, pairs, lsda, resolved


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    t = g.census.Target()
    imports = g.rebuild.Target()
    [frame] = [r for r in g.eh_frame_records(t.raw)[1] if r['start'] == g.A]
    print(g.census.SHA, frame)
    for caller, site in [(0x27a9840,0x27a9ae8), (0x27cc670,0x27cc87e), (0x27e00d0,0x27e02bd),
                         (0x28065e0,0x280676f), (0x2820440,0x2820631)]:
        edge(t, caller, site, g.A)
        print(hex(caller),hex(site),t.read(site,5).hex())
    one, two = map(Path, sys.argv[1:])
    if not (one.resolve()!=two.resolve()):
        raise AssertionError()
    first = check(t, imports, frame, one)
    second = check(t, imports, frame, two)
    if not (first == second):
        raise AssertionError()
