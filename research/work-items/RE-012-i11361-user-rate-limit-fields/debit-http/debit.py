# SPDX-License-Identifier: MIT
"""RE-012 #11361 Two arm 66 calls sharing the payer, held and usage maps."""
from pathlib import Path
import subprocess

# Starting signed funds, held, successes out of two attempts, query.
tests = [(45999,500,0,70), (46000,500,1,70), (91499,500,1,70),
         (91500,500,2,70), (91500,500,2,43), (91000,0,2,70)]
cases = [(70,91,start-held,0,q,130+91*count if q == 70 else 157)
         for start,held,count,q in tests]
prior = Path(__file__).resolve().parent.parent/'margin-http/margin.py'
src = prior.read_text().split('\nenv.update(install=')[0]
src = src[:src.index('fixtures =')] + src[src.index('source = source[:'):]
scope = dict(__file__=str(prior), cases=cases)
exec(compile(src, str(prior), 'exec'), scope)
a, b, d, x, check, ctx, env = (scope[k] for k in ('a','b','d','x','check','ctx','env'))
payer = b.dex+0x20000+152*(71-43)
tree, leaf = b.dex+0x128, b.dex+0x50000
debit = (0x447db40, 0x4717ed0, 0x3708fc0)
check(b.rel[0x64e7170] == debit[0] and b.rel[0x64df480] == 0x6355830, 'slots')
print('RELATIVE 64e7170 -> 447db40, 64df480 -> 6355830')
for line in subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'], text=True).splitlines():
    if line.startswith('00000000064dfb50 '):
        check('memcmp@GLIBC' in line, 'import')
        print(line.strip())
        break
else:
    raise AssertionError('missing import')


def setup(cpu, events):
    mem = cpu.memory
    if turn == 0:
        scope['fixture'] = start, held, start-held
        scope['install'](cpu, events)
        global initial
        initial = mem.bytes_at(payer,152)
        mem.put_bytes(tree, bytes(24))
    else:
        cpu.real.update(scope['extra'])
    cpu.real.update(debit)
    cpu.slots.pop(debit[0])
    mem.statics.update({0x64df480:0x6355830, 0x64dfb50:0x64dfb50})

    def alloc(m):
        check(turn == 0 and m.regs[x.RDI] == 232, 'allocation')
        m.regs[x.RAX] = leaf
        calls.append('alloc')

    def compare(m):
        r = m.regs
        check(turn == 1 and r[x.RDX] == 20 and r[x.RSI] == leaf+8, 'comparison')
        check(mem.bytes_at(r[x.RDI],20) == mem.bytes_at(leaf+8,20) == d.key(43), 'same key')
        r[x.RAX] = 0
        calls.append('equal')

    cpu.slots.update({0x6355830:alloc, 0x64dfb50:compare})
    step = cpu.step

    def observe(ins):
        pc = step(ins)
        if pc == 0x55f5bd9 and turn:
            check(cpu.regs[x.RAX] == start-held-45500*min(turn,count), 'second read')
            events.append(0)
        if pc == 0x447dc0c:
            check(cpu.regs[x.RAX] == payer, 'mutable pointer')
        if pc == 0x55f5c17:
            check(mem.read(payer+72,8) == start-45500*(turn+1), 'debit')
            events.append(1)
        return pc
    cpu.step = observe


def configure(m, *args):
    global turn, calls
    events = ctx['configure'](m, *args)
    mem = m.memory
    calls = []
    recipient = b.dex+0x30000+19*96
    for turn in range(2):
        avail = start-held-45500*min(turn,count)
        case = (70,91,avail,0 if turn<count else 53,query,130+91*min(turn+1,count))
        env['reserve'](mem, case, patches)
        paid = min(turn+1,count)
        check(mem.read(payer+72,8) == start-45500*paid, 'funds')
        check(mem.bytes_at(payer,72) == initial[:72] and mem.bytes_at(payer+80,72) == initial[80:], 'neighbors')
        check(mem.read(recipient+48,8) == 130+91*paid, 'reserve')
        check(mem.read(tree,8) == (leaf if paid else 0) and mem.read(tree+16,8) == int(paid>0), 'tree')
        if paid:
            check(mem.read(leaf+230,2) == 1 and mem.bytes_at(leaf+8,20) == d.key(43), 'leaf')
        check(calls == ['alloc','equal'][:paid], 'calls')
        print('state', turn, mem.read(payer+72,8), calls)
    return events


env['install'] = setup
ctx['env']['configure'] = configure
patches = None
for i, (start, held, count, query) in enumerate(tests):
    body, payload, path, steps = ctx['project'](query)
    check(body == env['ns']['lines'][i], 'body')
    print('PASS', tests[i], payload.hex(), steps, body.decode())
b.dump((0x58c23a0, 0x55f5af0, *a.writer, *scope['extra'], *debit), env['seen'])
start, held, count, query = tests[3]
for va, old, new, reason in [(0x447dd60, 0x29, 0x01, 'debit'),
                             (0x447dd70, 72, 80, 'debit'),
                             (0x370908c, 16, 8, 'tree'),
                             (0x370907c, 24, 28, 'leaf')]:
    check(a.raw(va,1)[0] == old, 'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason, 'wrong rejection')
        print('REJECT %x %x -> %x' % (va,old,new), reason)
    else:
        raise AssertionError('mutation')
