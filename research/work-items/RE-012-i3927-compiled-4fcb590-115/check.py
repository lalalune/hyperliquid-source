"""MIT. Static #115 freeze writer experiment. Run from the build directory."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone as cs

items = Path(sys.argv[1]) / 'research/work-items'
base = runpy.run_path(str(items / 'RE-012-node115-profiled-locks-02/verify.py'))
wave = items / 'RE-012-node115-node-runtime-profiled-locks-wave34'
previous, = [m for m in json.loads((wave / 'model.json').read_text(encoding="utf-8"))['models']
             if '4fcb590' in m['symbol']]
node = base['Node']()
writer = 0x4fcb590
typed = sys.argv[2] == 'typed'
obj = base['Obj'](sys.argv[2] + '.o')
functions = dict(obj.funcs())
decode = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decode.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def reject(fn, label):
    try:
        fn()
    except ValueError as error:
        require(str(error) == label, 'unexpected rejection')
        print('rejected', label)
        return
    raise ValueError('accepted mutation ' + label)


def sites(body):
    result = []
    end = 0
    for ins in decode.disasm(body, 0):
        end = ins.address + ins.size
        if ins.mnemonic == 'call' and ins.operands[0].type == cs.x86.X86_OP_IMM:
            result.append((ins.address + ins.imm_offset, 'direct', ins.mnemonic))
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                 for op in ins.operands):
            result.append((ins.address + ins.disp_offset, 'rip', ins.mnemonic))
    require(end == len(body), 'decode')
    return result


def dest(body, va, offset):
    return va + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def outside(body, target, rel):
    mask = {r['offset'] + j for r in rel for j in range(4)}
    return sum(x == y and i not in mask for i, (x, y) in enumerate(zip(body, target)))


def compare(f, va):
    b, rel = f['body'], f['rel']
    t, c, l, aug = node.func(va, len(f['lsda']))
    print(hex(va), 'model/target', len(b), len(t), 'raw', sum(x == y for x, y in zip(b, t)),
          'outside', outside(b, t, rel), 'fields', len(rel),
          'cfi', c == f['cfi'], 'augmentation', aug == f['augmentation'],
          'lsda', l == f['lsda'], 'lsda_diff', sum(x != y for x, y in zip(l, f['lsda'])))
    print('model', b.hex(), 'cfi', f['cfi'].hex(), 'lsda', *([f['lsda'].hex()] if f['lsda'] else []))
    print('target', t.hex(), 'cfi', c.hex(), 'lsda', *([l.hex()] if l else []))
    print('relocations', [(r['offset'], r['kind'], r['addend']) for r in rel])
    if va == writer:
        require((len(b), len(t), len(rel), len(f['lsda'])) == (2261, 2248, 70, 152), 'writer')
        require(c != f['cfi'] and l != f['lsda'], 'historical failures')
    elif typed:
        require(len(t) == len(b) and outside(b, t, rel) == len(b)-4*len(rel), 'body')
        require((c, l, aug) == (f['cfi'], f['lsda'], f['augmentation']), 'unwind')
        require([i[0] for i in sites(t)] == [r['offset'] for r in rel], 'helper sites')
    return t


def edge(t, va, r, symbol, expected, kind=4):
    require(r['symbol'].removeprefix('.text.') == symbol and
            (r['kind'], r['addend']) == (kind, -4), 'symbol')
    d = dest(t, va, r['offset'])
    require(d == expected, 'destination')
    print(hex(va), '+', hex(r['offset']), symbol, '->', hex(d))


def dealloc(t, va, r):
    edge(t, va, r, '_rjem_sdallocx', 0x64df4a0, 9)
    require(node.rel[0x64df4a0] == 0x635de30, 'sdallocx')


print(sys.argv[2], base['SHA'], 'capstone', cs.__version__)
freeze = runpy.run_path(str(items / 'RE-012-i3927-freeze-return-115/verify.py'))
stores = freeze['inspect'](*(node.func(a, 0)[0] for a in
                             [writer, 0x56186c0, 0x5a06600, 0x4f2fd70, 0x5b4dae0]))
print('apply stores', stores)
w, = [f for s, f in functions.items() if 'lock5enter' in s and '4fcb590' in s]
t = compare(w, writer)
old = bytes.fromhex(previous['body'])
require([r['offset'] for r in w['rel']] == [r['offset'] for r in previous['rel']], 'field offsets')
if not typed:
    require(old == w['body'], 'wave34 reproduction')
else:
    print('changed bytes', [(i, a, b) for i, (a, b) in enumerate(zip(old, w['body'])) if a != b])
ms, ts = sites(w['body']), sites(t)
require([o for o, _, _ in ms] == [r['offset'] for r in w['rel']] and
        [x[1:] for x in ms] == [x[1:] for x in ts], 'writer reference order')
excluded = {o+j for o, _, _ in ms+ts for j in range(4)}
usable = [i for i in range(len(t)) if i not in excluded]
print('writer common offsets outside both sets', sum(w['body'][i] == t[i] for i in usable),
      'of', len(usable), 'gained', [i for i in usable if w['body'][i] == t[i] != old[i]],
      'lost', [i for i in usable if old[i] == t[i] != w['body'][i]])
if typed:
    inner = base['Obj']('typed.o.inner')
    nested = dict(inner.funcs())
    rows, = [s for s in nested if '3VecTAhj20_' in s and '4Drop4drop' in s]
    outcome, = [s for s in nested if 'drop_in_placeNtNt' in s and '6layout7Outcome' in s]

seen = set()
for i, addr in [(49, 0x4f31f60), (51, 0x4f30fd0), (54, 0x4f30fd0), (65, 0x4f2fd70)]:
    r = w['rel'][i]
    name = r['symbol'].removeprefix('.text.')
    require(ms[i][1:] == ('direct', 'call') and (r['kind'], r['addend']) == (4, -4)
            and dest(t, writer, ts[i][0]) == addr, 'writer edge')
    print('writer ordinal', i, 'fields', ms[i][0], ts[i][0], name, '->', hex(addr))
    if (addr, name) in seen:
        continue
    seen.add((addr, name))
    f = functions[name]
    target = compare(f, addr)
    if not typed:
        require(len(f['body']) == 192 and len(target) == 86, 'old drop')
        continue
    call, free1, free2, resume = f['rel']
    edge(target, addr, call, rows, 0x5b4dae0)
    dealloc(target, addr, free1)
    dealloc(target, addr, free2)
    edge(target, addr, resume, '_Unwind_Resume', 0x63f0a50)
require(len(seen) == 3, 'drop count')
if not typed:
    sys.exit(0)

a = 0x5b4dae0
row = nested[rows]
t = compare(row, a)
call, free = row['rel']
edge(t, a, call, outcome, 0x5b232a0)
dealloc(t, a, free)
reject(lambda: edge(t, a, call, rows, 0x5b232a0), 'symbol')
wrong = bytearray(t)
wrong[call['offset']] ^= 1
reject(lambda: edge(wrong, a, call, outcome, 0x5b232a0), 'destination')

a = 0x5b232a0
f = nested[outcome]
t = compare(f, a)
table, *frees = f['rel']
for r in frees:
    dealloc(t, a, r)
edge(t, a, table, '.rodata.' + outcome, 0x93dc60, 2)
section = inner.names.index(table['symbol'])
text = inner.names.index('.text.' + outcome)
entries = sorted(inner.rel[section])
require(len(entries) == 13 and len(inner.data(section)) == 52, 'table length')
for i, (off, kind, add, sym) in enumerate(entries):
    require((off, kind, sym[2], sym[3]) == (4*i, 2, text, 0), 'table relocation')
offsets = [add-off for off, _, add, _ in entries]
print('jump table', offsets)


def check_table(data):
    require([0x93dc60 + d - a for d in struct.unpack('<13i', data)] == offsets, 'table data')


data = node.read(0x93dc60, 52)
check_table(data)
reject(lambda: check_table(bytes([data[0] ^ 1]) + data[1:]), 'table data')
