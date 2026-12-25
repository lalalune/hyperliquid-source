# SPDX-License-Identifier: MIT
"""RE-012 #11361. Start weighted reserves with an empty touched set."""
from pathlib import Path

prior = Path(__file__).resolve().parent.parent/'split-http/split.py'
src = prior.read_text().split("\nenv['install'] =")[0]
assert src.count('== 2,\'touched\'') == 1
src = src.replace("check(mem.read(tree+16,8) == 2,'touched')","audit(mem,paid)")
exec(compile(src,str(prior),'exec'))
insert = 0x3506430
history = []


def audit(mem,paid):
    size = 2 if paid else 0
    check(mem.read(tree+16,8) == size,'total')
    check(mem.read(tree,8) == (leaf if paid else 0),'root')
    if paid:
        check(mem.read(tree+8,8) == 0 and mem.read(leaf+230,2) == size,'height/count')
        check(mem.bytes_at(leaf+8,40) == d.key(43)+d.key(70),'keys')
        check(mem.bytes_at(leaf+48,180) == bytes([165])*180,'tail')
    check(history == (['alloc',1] if paid else []),'history')
    print('touched',size,history)


def empty(cpu, events):
    install(cpu,events)
    mem = cpu.memory
    cpu.real.add(insert)
    if not turn:
        history.clear()
        mem.put_bytes(tree,bytes(24))
        mem.put_bytes(leaf,bytes([165])*232)
    mem.statics[0x64df480] = 0x6355830

    def alloc(m):
        check(m.regs[x.RDI] == 232 and not history,'allocation')
        history.append('alloc')
        m.regs[x.RAX] = leaf

    cpu.slots[0x6355830] = alloc
    step = cpu.step

    def trace(ins):
        pc = step(ins)
        if pc == 0x3709018:
            check(mem.read(leaf+230,2) == 2,"length")
            check(mem.bytes_at(leaf+28,20) == d.key(70),"appended key")
        if pc == insert:
            arg = cpu.regs[x.RSI]
            check(mem.read(arg,8) == leaf and mem.read(leaf+230,2) == 1,'destination')
            check(mem.bytes_at(cpu.regs[x.RDX],20) == d.key(70),'incoming')
            history.append(mem.read(arg+16,8))
        return pc
    cpu.step = trace


env['install'] = empty
ctx['env']['configure'] = configure
patches = None
for i,(start,held,count,query) in enumerate(tests):
    head = 3*(i%2)
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],head,payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
for va,old,new,reason in [(0x35064b8,16,20,'appended key'),
                          (0x35064c6,230,228,'length'),
                          (0x370908b,71,79,'total')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
