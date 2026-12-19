"""Usage: bss_consistency.py ELF (run from the repository root).

.bss references are still compared by section only. This measures, over the pairs that survive (full constants,
relocation-aware data), whether they at least map our .bss addresses to #115 addresses consistently:

  functional  each of our .bss addresses meets one #115 address in every surviving placement
  injective   each #115 address is met from one of our addresses
  layout      for each of our sized .symtab OBJECT symbols in .bss reached at two or more offsets, the #115
              addresses keep the same differences (same relative layout inside the static)

It changes no pair; it reports what a .bss rule built on these checks would have to remove.
"""
import collections, struct, sys, importlib.util
from pathlib import Path
P = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', P / 'rerun.py'); rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
lb = rr.load_tool()
ours, target = lb.Elf(sys.argv[1]), lb.Elf(lb.TARGET)
_, final, _, fields = lb.match(ours, target)
funcs, crates = ours.symbols(), lb.local_crates()
BSS = ('.bss', '.tbss')

objects = []  # (start, size, name) of sized OBJECT symbols in .bss
_, off, size = ours.sections['.symtab']
_, strings, _ = ours.sections['.strtab']
for at in range(off, off + size, 24):
    name, info, _, _, value, st_size = struct.unpack_from('<IBBHQQ', ours.data, at)
    if info & 15 == 1 and st_size and ours.section_of(value) in BSS:
        objects.append((value, st_size, ours.cstr(strings + name)))
objects.sort()
starts = [s for s, _, _ in objects]

def through_got(elf, va):
    """The address a .got slot holds (RELATIVE), else va itself."""
    if elf.section_of(va) == '.got' and va in elf.slot and elf.slot[va][0] != 'import':
        return elf.slot[va][1]
    return va


seen = collections.defaultdict(set)        # our address -> #115 addresses
back = collections.defaultdict(set)        # #115 address -> our addresses
users = collections.defaultdict(set)       # our address -> (a, b) pairs
placements = collections.Counter()
for a, bs in final.items():
    kind = lb.origin(funcs.get(a), crates)
    for b in bs:
        for at, end in fields[a]:
            x = through_got(ours, a + end + struct.unpack_from('<i', ours.body(a), at)[0])
            if ours.section_of(x) not in BSS:
                continue
            y = through_got(target, b + end + struct.unpack_from('<i', target.body(b), at)[0])
            placements[kind] += 1
            if target.section_of(y) != ours.section_of(x):
                placements['section differs'] += 1
            seen[x].add(y)
            back[y].add(x)
            users[x].add((a, b))

print('surviving pairs', sum(map(len, final.values())), '.bss operand placements by origin', dict(placements))
print('our .bss addresses', len(seen), '#115 .bss addresses', len(back))
multi = {x: ys for x, ys in seen.items() if len(ys) > 1}
shared = {y: xs for y, xs in back.items() if len(xs) > 1}
print('functional: our addresses meeting more than one #115 address', len(multi),
      'pairs using them', len(set().union(set(), *(users[x] for x in multi))))
for x in sorted(multi)[:6]:
    print('    ', hex(x), sorted(map(hex, multi[x]))[:6], 'pairs', len(users[x]))
print('injective: #115 addresses met from more than one of our addresses', len(shared))
for y in sorted(shared)[:6]:
    print('    ', hex(y), sorted(map(hex, shared[y]))[:6])

import bisect


def symbol(x):
    i = bisect.bisect_right(starts, x) - 1
    if i >= 0 and x < objects[i][0] + objects[i][1]:
        return f'{objects[i][2][:70]}+{x - objects[i][0]:#x}'
    return '?'


# Components of the graph that joins each of our addresses to the #115 addresses it meets. A one-to-one
# assignment can exist only where a component has as many of our addresses as #115 addresses.
parent = {}


def find(n):
    while parent.setdefault(n, n) != n:
        parent[n] = parent[parent[n]]
        n = parent[n]
    return n


for x, ys in seen.items():
    for y in ys:
        parent[find(('o', x))] = find(('t', y))
parts = collections.defaultdict(lambda: [set(), set()])
for x in seen:
    parts[find(('o', x))][0].add(x)
for y in back:
    parts[find(('t', y))][1].add(y)
sizes = collections.Counter((len(xs), len(ys)) for xs, ys in parts.values())
balanced = sum(n for (p, q), n in sizes.items() if p == q)
complete = sum(all(seen[x] == ys for x in xs) for xs, ys in parts.values())
print('components', len(parts), 'balanced (as many of ours as #115)', balanced, 'unbalanced', len(parts) - balanced,
      'complete (each of ours meets every #115 address of its component)', complete)
print('    component sizes (ours, #115): count', sorted(sizes.items(), key=lambda kv: -kv[1])[:12])
for xs, ys in sorted(parts.values(), key=lambda p: -len(p[0]))[:4]:
    print('    ', len(xs), len(ys), collections.Counter(symbol(x).split('+')[0] for x in xs).most_common(3))
for xs, ys in [p for p in parts.values() if len(p[0]) != len(p[1])][:6]:
    print('     unbalanced', len(xs), len(ys), sorted({symbol(x) for x in xs})[:3])

inside = collections.defaultdict(dict)
for x, ys in seen.items():
    i = bisect.bisect_right(starts, x) - 1
    if i >= 0 and x < objects[i][0] + objects[i][1] and len(ys) == 1:
        inside[i][x] = next(iter(ys))
checked = bad = 0
examples = []
for i, m in inside.items():
    if len(m) < 2:
        continue
    checked += 1
    deltas = {y - x for x, y in m.items()}
    if len(deltas) > 1:
        bad += 1
        if len(examples) < 6:
            examples.append((objects[i][2][:90], {hex(x - objects[i][0]): hex(y) for x, y in sorted(m.items())}))
print('layout: our .bss symbols reached at two or more offsets', checked, 'with differing #115 offsets', bad)
for e in examples:
    print('    ', e)
