"""Usage: why_removed.py ELF (run from the repository root). Why the relocation-aware data rule removes pairs that the section rule keeps (release build vs #115)."""
import collections, struct, sys, importlib.util
from pathlib import Path
P = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', P / 'rerun.py'); rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
sec, rel = rr.load_tool(data='section'), rr.load_tool()
o1, t1 = sec.Elf(sys.argv[1]), sec.Elf(sec.TARGET)
_, fin_s, _, fields = sec.match(o1, t1)
ours, target = rel.Elf(sys.argv[1]), rel.Elf(rel.TARGET)
_, fin_r, _, _ = rel.match(ours, target)
R = rel.resolve
lost = [(a, b) for a, bs in fin_s.items() for b in bs if b not in fin_r.get(a, ())]
print('pairs kept by section rule, removed by relocation rule:', len(lost))
reasons = collections.Counter(); examples = collections.defaultdict(list)
def classify(va, vb, depth=0):
    lay = R.object_layout(rel, ours, va, target, vb)
    if lay is None:
        size = R.data_extent(rel, ours, va)
        sa = [w - va for w in R.slots_in(ours, va, size)]; sb = [w - vb for w in R.slots_in(target, vb, size)]
        return ('layout: slot offsets differ' if sa != sb else 'layout: bytes outside slots differ'), (hex(va), hex(vb), size)
    for k, sa, sb in lay:
        if sa[1] or sb[1]:
            if (sa[1], sa[2]) != (sb[1], sb[2]): return 'slot: symbol differs', (sa[1], sb[1])
            continue
        x, y = ours.names(sa[2]), target.names(sb[2])
        if x[0] != y[0] or (x[0] == 'data' and x[1] != y[1]): return 'slot: kind differs', (x[0], y[0])
        if x[0] == 'data' and x[1] == '.rodata':
            n = R.constant_extent(rel, ours, sa[2])
            if ours.bytes_at(sa[2], n) != target.bytes_at(sb[2], n):
                return 'slot: .rodata constant differs', (ours.bytes_at(sa[2], min(n, 70)), target.bytes_at(sb[2], min(n, 70)))
        elif x[0] == 'function':
            if y[1] not in fin_r.get(x[1], ()): return 'slot: function not a surviving pair', (hex(x[1]), hex(y[1]))
        elif x[0] == 'object' and depth < 4:
            r = classify(sa[2], sb[2], depth + 1)
            if r: return 'nested ' + r[0], r[1]
        elif x[0] == 'inside':
            if x[2] != y[2] or y[1] not in fin_r.get(x[1], ()): return 'slot: inside host not a pair', None
    return None
direct = 0
for a, b in lost:
    found = None
    for at, end in fields[a]:
        x = ours.names(a + end + struct.unpack_from('<i', ours.body(a), at)[0])
        y = target.names(b + end + struct.unpack_from('<i', target.body(b), at)[0])
        if x[0] == 'object' and y[0] == 'object':
            found = classify(x[2], y[2])
            if found: break
    if found:
        direct += 1; reasons[found[0]] += 1
        if len(examples[found[0]]) < 6: examples[found[0]].append((hex(a), hex(b), found[1]))
    else:
        reasons['indirect: a callee or other reference was removed'] += 1
for k, v in reasons.most_common():
    print(v, k)
    for e in examples[k]: print('    ', str(e)[:300])
