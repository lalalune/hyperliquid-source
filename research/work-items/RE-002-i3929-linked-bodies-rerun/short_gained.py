"""Usage: short_gained.py ELF (run from the repository root). Pairs (ours, #115) that the short-constant rule keeps
and the 4-byte floor removes, grouped by the extent n of the first short constant that differs beyond n bytes."""
import collections, struct, sys, importlib.util
from pathlib import Path
P = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', P / 'rerun.py'); rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
f4, fu = rr.load_tool(constants='full4'), rr.load_tool()
o4, t4 = f4.Elf(sys.argv[1]), f4.Elf(f4.TARGET)
_, fin4, _, fields = f4.match(o4, t4)
ours, target = fu.Elf(sys.argv[1]), fu.Elf(fu.TARGET)
_, fin, _, _ = fu.match(ours, target)
R = fu.resolve
gained = [(a, b) for a, bs in fin.items() for b in bs if b not in fin4.get(a, ())]
lost = [(a, b) for a, bs in fin4.items() for b in bs if b not in fin.get(a, ())]
print('pairs kept by the short-constant rule, removed by the 4-byte floor:', len(gained), 'bodies', len({a for a, _ in gained}))
print('pairs removed by the short-constant rule, kept by the 4-byte floor:', len(lost))
reasons, examples = collections.Counter(), collections.defaultdict(list)
for a, b in gained:
    found = None
    for at, end in fields[a]:
        x = a + end + struct.unpack_from('<i', ours.body(a), at)[0]
        y = b + end + struct.unpack_from('<i', target.body(b), at)[0]
        if ours.section_of(x) != '.rodata' or fu.jump_table(ours, a, x):
            continue
        n = R.short_extent(fu, ours, x, target, y)
        if n is not None and ours.bytes_at(x, 4) != target.bytes_at(y, 4):
            found = n, ours.bytes_at(x, n + 6), target.bytes_at(y, n + 6)
            break
    key = f'direct: a {found[0]}-byte constant' if found else 'indirect: through a callee, object or object slot'
    reasons[key] += 1
    if found and len(examples[key]) < 5:
        examples[key].append((hex(a), hex(b), found[1], found[2]))
for k, v in sorted(reasons.items()):
    print(v, k)
    for e in examples[k]:
        print('    ', e)
