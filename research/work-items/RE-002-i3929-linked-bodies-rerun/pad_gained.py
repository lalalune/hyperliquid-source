"""Usage: pad_gained.py ELF (run from the repository root). Pairs (ours, #115) that the padding exception keeps
and the round-5 rule (constants='short') removes, and the direct constants where it applies."""
import collections, struct, sys, importlib.util
from pathlib import Path
P = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', P / 'rerun.py'); rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
fs, fu = rr.load_tool(constants='short'), rr.load_tool()
os_, ts = fs.Elf(sys.argv[1]), fs.Elf(fs.TARGET)
_, fins, _, fields = fs.match(os_, ts)
ours, target = fu.Elf(sys.argv[1]), fu.Elf(fu.TARGET)
ours._operand_targets, target._operand_targets = os_._operand_targets, ts._operand_targets
_, fin, _, _ = fu.match(ours, target)
R = fu.resolve
gained = [(a, b) for a, bs in fin.items() for b in bs if b not in fins.get(a, ())]
lost = [(a, b) for a, bs in fins.items() for b in bs if b not in fin.get(a, ())]
print('pairs kept by the padding exception, removed by the round-5 rule:', len(gained), 'bodies', len({a for a, _ in gained}))
print('pairs removed by the padding exception, kept by the round-5 rule:', len(lost))
reasons, examples, constants = collections.Counter(), collections.defaultdict(list), set()
for a, b in gained:
    found = None
    for at, end in fields[a]:
        x = a + end + struct.unpack_from('<i', ours.body(a), at)[0]
        y = b + end + struct.unpack_from('<i', target.body(b), at)[0]
        if ours.section_of(x) != '.rodata' or fu.jump_table(ours, a, x):
            continue
        n = R.constant_extent(fu, ours, x)
        m = R.padded_extent(fu, ours, x, target, y, n)
        if m is not None and ours.bytes_at(x, n) != target.bytes_at(y, n):
            found = m, n, x, y
            break
    key = 'direct: a padded constant' if found else 'indirect: through a callee, object or object slot'
    reasons[key] += 1
    if found:
        constants.add(found[2:])
        if len(examples[key]) < 8:
            m, n, x, y = found
            examples[key].append((hex(a), hex(b), hex(x), hex(y), m, n, ours.bytes_at(x, n), target.bytes_at(y, n)))
for k, v in sorted(reasons.items()):
    print(v, k)
    for e in examples[k]:
        print('    ', e)
print('distinct padded constant pairs (ours, #115) met directly:', len(constants))
for h in ('0x9672a0',):
    a = int(h, 16)
    print(h, 'pairs round-5 rule', [hex(b) for b in fins.get(a, ())], 'padding exception', [hex(b) for b in fin.get(a, ())])
