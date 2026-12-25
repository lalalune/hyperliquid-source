# SPDX-License-Identifier: MIT
"""RE-012 #11361. Promote into an existing root and use a relocated edge."""
from pathlib import Path

base = Path(__file__).resolve().parent.parent/'root-growth-http/growth.py'
source = base.read_text().split("\nenv['install'] = full")[0]
context = dict(__file__=str(base))
exec(compile(source,str(base),'exec'),context)
globals().update({k:v for k,v in context.items() if not k.startswith('__')})
siblings = [root+512*i for i in range(1,6)]
seps = [60,80,100,120,140]
rows = [list(range(k+1,k+6)) for k in seps]
initial = [1,2,3,4,5,6,7,8,51,52,53]


def audit(mem,paid):
    check(mem.read(tree,8) == root and mem.read(tree+8,8) == 1,'root')
    check(mem.read(tree+16,8) == 41+2*bool(paid),'total')
    check(allocs == ([232] if paid else []),'allocator')
    keys = ([7] if paid else [])+seps
    children = ([leaf,right] if paid else [leaf])+siblings
    values = ([initial[:6],[8,43,51,52,53]] if paid else [initial])+rows
    if paid:
        values[2] = rows[0]+[70]
        check(copies == [(148,520,80),(28+512,48+512,60),
                         (1032,1052,100),(1264,1272,40)],'transfers')
        if not context['turn'] or count == 2:
            check((70,siblings[0]) in reads and (43,right) in reads,'route')
    else:
        check(not copies and not reads,'refusal')
    check(mem.read(root+230,2) == len(keys) and mem.bytes_at(root+8,20*len(keys)) == packed(keys),'separator')
    for i,(child,row) in enumerate(zip(children,values,strict=True)):
        check(mem.read(root+232+i*8,8) == child,'edge')
        check(mem.read(child,8) == root and mem.read(child+228,2) == i,'parent')
        check(mem.read(child+230,2) == len(row) and mem.bytes_at(child+8,len(row)*20) == packed(row),'row')
    print('root/children/transfers/route',keys,values,copies,[(q,n-leaf) for q,n in reads])


def branch(cpu,events):
    full(cpu,events)
    mem = cpu.memory
    if not context['turn']:
        mem.put_bytes(tree,struct.pack('<3Q',root,1,41))
        mem.put_bytes(root,bytes(8)+packed(seps).ljust(220,b'\xa5')+struct.pack('<HH',0,5)
                      +struct.pack('<6Q',leaf,*siblings)+bytes([165])*48)
        for i,(node,row) in enumerate(zip([leaf]+siblings,[initial]+rows,strict=True)):
            mem.put_bytes(node,struct.pack('<Q',root)+packed(row).ljust(220,b'\xa5')+struct.pack('<HH',i,len(row)))

    def cmp(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        addr = src-(src-leaf)%512
        check(n == 20 and addr in [root,leaf,right,*siblings] and
              src-addr in range(8,8+20*mem.read(addr+230,2),20),'compare')
        l,r = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        q = {d.key(k):k for k in [43,70]}[l]
        if not reads or reads[-1] != (q,addr):
            reads.append((q,addr))
        m.regs[x.RAX] = ((l>r)-(l<r)) & 0xffffffff

    def move(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        if src >= root+232:
            check(n == 40,'edge width')
            check(dst == src+8,'edge stride')
        elif src >= root:
            check(n == 100 and dst == src+20,'separator shift')
        copies.append((src-leaf,dst-leaf,n))
        mem.put_bytes(dst,mem.bytes_at(src,n))
        m.regs[x.RAX] = dst

    cpu.slots.update({0x64dfb50:cmp,0x64df508:move,0x64df568:move})


context.update(initial=initial,audit=audit,patches=None)
env['install'] = branch
ctx['env']['configure'] = configure
for i,(start,held,count,query) in enumerate(tests):
    context.update(start=start,held=held,count=count,query=query,head=3*(i%2))
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],context['head'],payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
for va,old,new,reason in [(0x3506b5c,3,2,'edge width'),(0x3506b55,248,240,'edge stride'),
                          (0x3506c4d,228,226,'parent')]:
    check(a.raw(va,1)[0] == old,'anchor')
    context['patches'] = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
