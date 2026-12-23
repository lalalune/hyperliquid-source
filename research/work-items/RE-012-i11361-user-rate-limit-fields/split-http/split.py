# SPDX-License-Identifier: MIT
"""RE-012 #11361 Two weighted reserve attempts, wrapped and contiguous."""
from pathlib import Path
import struct

base = Path(__file__).resolve().parent.parent/'debit-http/debit.py'
source = base.read_text().split('\ndef setup(')[0]
# Cash, held, successes, query. Each pair uses contiguous then wrapped routes.
tests = [(cash,500,count,q) for cash,count,q in
         [(45999,0,70),(51686,1,70),(51687,2,70),(51687,2,43)] for _ in range(2)]
source = source[:source.index('tests =')] + source[source.index('cases ='):]
g = dict(__file__=str(base), tests=tests)
exec(compile(source,str(base),'exec'),g)
a,b,d,x,check,ctx,env,scope,payer,tree,leaf = (
    g[k] for k in 'a b d x check ctx env scope payer tree leaf'.split())
tracker = b.exchange+0x1348
routes = b.dex+0x51000
other = b.dex+0x20000+152
settle = (0x4479590,0x4477930,0x4717440,0x3ee6740)
check(b.rel[0x64e7918] == settle[0], 'distributor')
print('RELATIVE 64e7918 -> 4479590')


def install(cpu, events):
    mem = cpu.memory
    if turn == 0:
        scope['fixture'] = start, held, start-held
        scope['install'](cpu, events)
        mem.put_bytes(tree,struct.pack('<3Q',leaf,0,2))
        mem.put_bytes(leaf+8,d.key(43)+d.key(70))
        mem.write(leaf+230,2,2)
        mem.put_bytes(other+8,bytes(72))
        mem.write(other+16,8,8)
        mem.write(other+72,8,101)
        mem.write(b.dex+0x378,8,1<<63)
        mem.put_bytes(b.dex+0x4e0,struct.pack('<d',1.25))
        mem.put_bytes(tracker+0x48,struct.pack('<4Q',4,routes,head,2))
        for j,(key,rate) in enumerate([(70,0.125),(43,0.25)]):
            mem.put_bytes(routes+32*((head+j)%4),struct.pack('<20s4xd',d.key(key),rate))
        mem.put_bytes(tracker+0x98,d.key(43))
        mem.write(tracker+0x178,8,17)
    cpu.real.update((*scope['extra'],*g['debit'],*settle))
    cpu.slots.clear()
    mem.statics[0x64dfb50] = 0x64dfb50

    def compare(m):
        r = m.regs
        check(r[x.RDX] == 20 and r[x.RSI] in (leaf+8,leaf+28),'memcmp')
        left,right = (mem.bytes_at(r[k],20) for k in (x.RDI,x.RSI))
        check(left in (d.key(43),d.key(70)) and left >= right,'order')
        r[x.RAX] = int(left > right)

    cpu.slots[0x64dfb50] = compare
    step = cpu.step

    def observe(ins):
        pc = step(ins)
        r = cpu.regs
        if pc == 0x55f5bd9 and turn:
            check(r[x.RAX] == available,'available')
            events.append(0)
        if pc == 0x55f5c17:
            check(mem.read(payer+72,8) == available+held-45500,'debit')
            events.append(1)
        if pc == 0x4477930:
            key,amount = [(70,5687),(43,11375),(43,28438)][len(credits)]
            check(mem.bytes_at(r[x.RSI],20) == d.key(key),'recipient')
            check(r[x.RDX] == amount,'payment')
            credits.append((key,amount))
        if pc == 0x44779f1:
            check(r[x.RAX] == (payer if credits[-1][0] == 43 else other),'alias')
        if pc == 0x55f5c2f:
            check(len(credits) == 3,'payments')
            events.append(2)
        return pc
    cpu.step = observe


def configure(m,*args):
    global turn,credits,available
    events = ctx['configure'](m,*args)
    mem = m.memory
    for turn in range(2):
        credits = []
        available = start-held-5687*min(turn,count)
        paid = min(turn+1,count)
        env['reserve'](mem,(70,91,available,0 if turn<count else 53,query,130+91*paid),patches)
        cash = mem.read(payer+72,8),mem.read(other+72,8)
        check(cash == (start-5687*paid,101+5687*paid),'cash')
        check(mem.read(tree+16,8) == 2,'touched')
        check(mem.read(b.dex+0x30000+19*96+48,8) == 130+91*paid,'weight')
        check(mem.read(tracker+0x178,8) == 17+56875*paid,'tracker')
        print('head/available/credits/cash/tracker',head,available,credits,cash,mem.read(tracker+0x178,8))
    return events


env['install'] = install
ctx['env']['configure'] = configure
patches = None
for i,(start,held,count,query) in enumerate(tests):
    head = 3*(i%2)
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],head,payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle),env['seen'])
for va,old,new,reason in [(0x44796bd,0x58,0x60,'recipient'),
                          (0x44797a3,0x18,0x14,'payment'),
                          (0x4479836,0x29,1,'payment')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
