# SPDX-License-Identifier: MIT
"""RE-012 #11361 reserve against the same perp row used for volume."""
from pathlib import Path

root = Path(__file__).resolve().parent.parent
prior = root/'reserve-http/reserve.py'
source = prior.read_text().split('\npatches = None')[0]
# signed starting value, held (None for miss), expected available
fixtures = [(46000, 500, 45500), (46000, 501, 45499), (45500, None, 45500),
            (45499, None, 45499), (45500, 0, 45500), (45500, 45501, 0),
            (-1, 0, 0), (-(1<<63), None, 0), ((1<<63)-1, (1<<64)-1, 0)]
cases = [(70, 91, avail, 0 if avail >= 45500 else 53, 70, 221 if avail >= 45500 else 130)
         for _, _, avail in fixtures]
source = source[:source.index('cases = [')] + source[source.index('prior = root'):]
hook = '    cpu.slots.update({b.rel[s]:event(i) for i, s in enumerate(slots)})'
assert source.count(hook) == 1
source = source.replace(hook, '''    cpu.slots.update({b.rel[s]:event(i) for i, s in enumerate(slots) if i})
    install(cpu, events)''')
env = dict(__file__=str(prior), cases=cases)
exec(compile(source, str(prior), 'exec'), env)
a, b, d, x, check = (env[k] for k in ('a','b','d','x','check'))
ctx = env['ctx']
edges = {0x64e5078:0x446bdd0, 0x64e6d20:0x3beb980, 0x64e5ae8:0x421a520}
extra = (*edges.values(), 0x4716be0, 0x47171f0, 0x3ee6af0, *d.helpers[:3])
for s, dest in edges.items():
    check(b.rel[s] == dest, 'slot')
    print('RELATIVE %x -> %x' % (s, dest))


def install(cpu, events):
    start, held, available = fixture
    mem = cpu.memory
    cpu.real.update(extra)
    mem.statics.update(edges)
    mem.statics[0x64fdaf8] = 0  # initialized Once
    mem.write(b.dex+0x509, 1, 0)
    mem.put_bytes(b.dex+0x148, bytes(24))
    payer = b.dex+0x20000+152*(71-43)
    mem.put_bytes(payer+8, bytes(64))
    mem.write(payer+16, 8, 8)
    mem.write(payer+72, 8, start)
    ids = list(range(56))
    if held is None:
        ids.remove(43)
    for row, n in d.table(mem, b.dex+168, b.dex+0x40000, ids, ctx['oracle'], 112, 88):
        mem.write(row+64, 8, 501)
        mem.write(row+72, 8, held if n == 43 else 77777)
    step = cpu.step

    def observe(ins):
        pc = step(ins)
        if pc == 0x446be06:
            check(cpu.regs[x.RAX] == payer, 'perp pointer')
        if pc == 0x446be7d:
            ptr = 0 if held is None else b.dex+0x40000+112*43
            check(cpu.regs[x.RAX] == ptr, 'held pointer')
        if pc == 0x55f5bd9:
            result = cpu.regs[x.RAX]
            print('balance', fixture, hex(payer), result)
            check(result == available, 'available')
            events.append(0)
        return pc
    cpu.step = observe


env.update(install=install, patches=None)
for i, (fixture, case) in enumerate(zip(fixtures, cases, strict=True)):
    env['case'] = case
    body, payload, path, steps = ctx['project'](case[4])
    check(body == env['ns']['lines'][i], 'body')
    print('PASS', payload.hex(), steps, body.decode())
b.dump((0x58c23a0, 0x55f5af0, *a.writer, *extra), env['seen'])
for i, va, old, new in [(0, 0x3beba26, 72, 64), (0, 0x446be89, 72, 64),
                        (5, 0x446bf22, 0x42, 0x43)]:
    fixture, case = fixtures[i], cases[i]
    check(a.raw(va, 1)[0] == old, 'control byte')
    env.update(case=case, patches={va:new})
    try:
        ctx['project'](case[4])
    except ValueError as e:
        check(str(e) == 'available', 'wrong rejection')
        print('REJECT %x %x -> %x' % (va, old, new))
    else:
        raise AssertionError('insensitive control')
