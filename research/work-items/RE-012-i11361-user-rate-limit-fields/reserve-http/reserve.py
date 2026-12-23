# SPDX-License-Identifier: MIT
"""RE-012 #11361 arm 66 to info arm 22 on the same synthetic exchange."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / 'usage-alias'))
import alias115 as a

x, check, M = a.x, a.check, a.b.MAX
limit = M//20
# beneficiary (None means signer 43), amount, balance, expected error, query, expected reserve
cases = [
    (None, 12, 6000, 0, 43, 169),
    (50, 12, 6000, 0, 50, 167),
    (50, 12, 6000, 0, 43, 157),
    (70, 90, 45000, 0, 70, 220),
    (70, 91, 45500, 0, 70, 221),
    (70, 91, 45499, 0x35, 70, 130),
    (55, 12, 6000, 0, 55, M),
    (90, 12, 6000, 0x36, 90, 0),
    (90, 12, 6000, 0x36, 43, 157),
    (50, 0, 0, 0, 50, 155),
    (50, limit, M, 0x154, 50, 155),
    (50, limit-1, M, 0x154, 50, 155),
    (50, limit//500+1, M, 0x154, 50, 155),
    (50, limit//500, M, 0, 50, 155+limit//500),
]
prior = root / 'dense-http/reply.py'
source = prior.read_text().split('\nseen = set()')[0]
start, end = source.index('inputs ='), source.index('wire =')
source = source[:start] + """usage[55] = (175, M-2)
inputs = ''.join('%d %d %d\\n' % (oracle[q][3], usage.get(q, (0,0))[0], result)
                 for _, _, _, _, q, result in cases)
""" + source[end:]
ctx = dict(__file__=str(prior), M=M, cases=cases)
exec(compile(source, str(prior), 'exec'), ctx)
b, d, ns = ctx['b'], ctx['d'], ctx['ns']
slots = (0x64e5078, 0x64e7170, 0x64e7918)
seen = set()


def reserve(mem, case, patches):
    target, amount, balance, error, query, expected = case
    cpu = x.Machine(b.image, patches)
    cpu.memory = mem
    cpu.real = {*a.writer, 0x55f5af0}
    cpu.calls = {addr:lambda m: None for addr in (0x44e0810, 0x5630000)}
    events = []
    for s in slots:
        mem.statics[s] = b.rel[s]

    def event(i):
        def call(m):
            r = m.regs
            check(r[x.RDI] == b.dex, 'house')
            if i < 2:
                check(mem.bytes_at(r[x.RSI], 20) == d.key(43), 'payer')
            else:
                check(r[x.RSI] == 0 and r[x.RCX] == b.exchange+0x1348, 'context')
            if i:
                check(r[x.RDX] == amount*500, 'cost')
            else:
                r[x.RAX] = balance
            events.append(i)
        return call

    cpu.slots.update({b.rel[s]:event(i) for i, s in enumerate(slots)})
    out = x.HEAP_BASE+0x8000
    arg, payer = out+256, out+320
    mem.put_bytes(x.STACK_TOP-1024, bytes(1024))
    mem.write(arg, 8, amount)
    mem.write(arg+8, 1, int(target is not None))
    mem.put_bytes(arg+9, d.key(target or 70))
    mem.put_bytes(payer, d.key(43))
    ret = cpu.run(0x58c23a0, {x.RDI:out, x.RSI:arg, x.RDX:payer, x.RCX:b.exchange})
    check(ret == out and mem.read(out, 1) == (15 if error else 14), 'tag')
    if error:
        check(mem.read(out+16, 2) == error, 'error')
    check(events == ({0:[0,1,2], 0x35:[0]}.get(error, [])), 'events')
    seen.update(cpu.seen)
    print('arm66', case, events, cpu.steps)


def configure(m, *args):
    events = ctx['configure'](m, *args)
    reserve(m.memory, case, patches)
    return events


ctx['env']['configure'] = configure
patches = None
for case, expected in zip(cases, ns['lines'], strict=True):
    body, payload, path, steps = ctx['project'](case[4])
    check(body == expected, (case, body, expected))
    print('PASS', payload.hex(), len(path), steps, 200, 'application/json', body.decode())
for s in slots:
    print('RELATIVE %x -> %x' % (s, b.rel[s]))
b.dump((0x58c23a0, 0x55f5af0, *a.writer), seen)
case = cases[4]
for va, old, new in [(0x55f5b44, 0x44, 0x45), (0x55f5c37, 40, 8), (0x55f5c4a, 40, 8)]:
    check(a.raw(va, 1)[0] == old, 'anchor')
    patches = {va:new}
    body = ctx['project'](case[4])[0]
    check(body != ns["lines"][4], 'corruption')
    print('REJECT %x' % va, body.decode())
