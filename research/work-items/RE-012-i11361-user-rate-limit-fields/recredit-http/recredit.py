# SPDX-License-Identifier: MIT
"""RE-012 #11361 Follow the reserve fee back into the payer's own cash row."""
from pathlib import Path
import struct

base = Path(__file__).resolve().parent.parent/'debit-http/debit.py'
source = base.read_text().split('\ndef setup(')[0]
tests = [(45999,500,0,70), (46000,500,2,70), (46000,500,2,43), (45500,0,2,70)]
source = source[:source.index('tests =')] + source[source.index('cases ='):]
g = dict(__file__=str(base), tests=tests)
exec(compile(source,str(base),'exec'),g)
a,b,d,x,check,ctx,env,scope,payer,tree,leaf = (
    g[k] for k in 'a b d x check ctx env scope payer tree leaf'.split())
tracker = b.exchange+0x1348
settle = (0x4479590,0x4477930,0x4717440,0x3ee6740)
check(b.rel[0x64e7918] == settle[0], 'distributor')
print('RELATIVE 64e7918 -> 4479590')


def install(cpu, events):
    mem = cpu.memory
    if turn == 0:
        scope['fixture'] = start, held, start-held
        scope['install'](cpu, events)
        mem.put_bytes(tree, bytes(24))
        mem.write(b.dex+0x378,8,1<<63)
        mem.put_bytes(b.dex+0x4e0,struct.pack('<d',1.25))
        mem.put_bytes(tracker+0x48,struct.pack('<4Q',0,8,0,0))
        mem.put_bytes(tracker+0x98,d.key(43))
        mem.write(tracker+0x178,8,17)
    cpu.real.update((*scope['extra'],*g['debit'],*settle))
    cpu.slots.clear()
    mem.statics.update({0x64df480:0x6355830,0x64dfb50:0x64dfb50})

    def alloc(m):
        check(not turn and m.regs[x.RDI] == 232,'leaf')
        m.regs[x.RAX] = leaf

    def compare(m):
        r = m.regs
        check(r[x.RDX] == 20 and r[x.RSI] == leaf+8,'memcmp')
        check(mem.bytes_at(r[x.RDI],20) == mem.bytes_at(leaf+8,20) == d.key(43),'key')
        r[x.RAX] = 0

    cpu.slots.update({0x6355830:alloc,0x64dfb50:compare})
    step = cpu.step

    def observe(ins):
        pc = step(ins)
        r = cpu.regs
        if pc == 0x55f5bd9 and turn:
            check(r[x.RAX] == start-held,'available')
            events.append(0)
        if pc == 0x55f5c17:
            check(mem.read(payer+72,8) == start-45500,'debit')
            events.append(1)
        if pc == 0x4477930:
            check(mem.bytes_at(r[x.RSI],20) == d.key(43) and r[x.RDX] == 45500,'route')
        if pc == 0x44779f1:
            check(r[x.RAX] == payer,'alias')
        if pc == 0x4477b49:
            check(mem.read(payer+72,8) == start,'credit')
            credits.append(start)
        if pc == 0x55f5c2f:
            check(mem.read(tracker+0x178,8) == 17+56875*(turn+1),'value')
            events.append(2)
        return pc
    cpu.step = observe


def configure(m,*args):
    global turn,credits
    events = ctx['configure'](m,*args)
    mem = m.memory
    credits = []
    for turn in range(2):
        paid = min(turn+1,count)
        env['reserve'](mem,(70,91,start-held,0 if count else 53,query,130+91*paid),patches)
        check(credits == [start]*paid and mem.read(payer+72,8) == start,'cash')
        check(mem.read(tree+16,8) == int(bool(count)), 'touched')
        check(mem.read(b.dex+0x30000+19*96+48,8) == 130+91*paid,'weight')
        check(mem.read(tracker+0x178,8) == 17+56875*paid,'tracker')
        print('cash/value/credits',start,mem.read(tracker+0x178,8),credits)
    return events


env['install'] = install
ctx['env']['configure'] = configure
patches = None
for i,(start,held,count,query) in enumerate(tests):
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle),env['seen'])
for va,old,new,reason in [(0x44798d2,0xfa,0xea,'route'),
                          (0x4477b3d,1,0x29,'credit'),
                          (0x447998e,0x78,0x70,'value')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
