"""Usage: object_stats.py ELF. Reference kinds in the surviving pairs of one build against #115 (relocs data, full constants)."""
import collections, struct, sys, importlib.util
from pathlib import Path
P = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', P / 'rerun.py'); rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
lb = rr.load_tool()
ours, target = lb.Elf(sys.argv[1]), lb.Elf(lb.TARGET)
first, final, skipped, fields = lb.match(ours, target)
syms, crates = ours.symbols(), lb.local_crates()
kinds = collections.Counter(); own = collections.Counter(); objs = set(); ownobjs = set(); slots = collections.Counter()
for a, bs in final.items():
    isown = lb.origin(syms.get(a), crates) == 'own' and ours.section_of(a) == '.text'
    for b in bs:
        for at, end in fields[a]:
            x = ours.names(a + end + struct.unpack_from('<i', ours.body(a), at)[0])
            y = target.names(b + end + struct.unpack_from('<i', target.body(b), at)[0])
            k = x[0] if x[0] != 'data' else 'data ' + x[1]
            kinds[k] += 1
            if isown: own[k] += 1
            if x[0] == 'object':
                objs.add((x[2], y[2]))
                if isown: ownobjs.add((x[2], y[2]))
for va, vb in objs:
    for k, sa, sb in lb.resolve.object_layout(lb, ours, va, target, vb):
        slots['symbol' if sa[1] else ours.names(sa[2])[0] if ours.names(sa[2])[0] != 'data' else 'data ' + ours.names(sa[2])[1]] += 1
print('surviving pairs', sum(map(len, final.values())), 'operand kinds', dict(kinds))
print('first-party operand kinds', dict(own))
print('distinct object pairs compared and corresponding', len(objs), 'first-party', len(ownobjs), 'bytes', sum(lb.resolve.data_extent(lb, ours, v) for v, _ in objs))
print('relocation slots inside them by destination kind', dict(slots))
for va, vb in sorted(ownobjs):
    print('  first-party object', hex(va), '->', hex(vb), 'extent', lb.resolve.data_extent(lb, ours, va), 'section', ours.section_of(va),
          'slots', [(k, sa[1] or hex(sa[2]), sb[1] or hex(sb[2])) for k, sa, sb in lb.resolve.object_layout(lb, ours, va, target, vb)])
