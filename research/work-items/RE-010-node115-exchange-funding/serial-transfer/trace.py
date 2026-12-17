"""Trace one account from the funding transfer using the real serial branch."""
from pathlib import Path
import sys
from unittest.mock import patch

parent = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(parent), str(parent/'root-growth')]
import settlement as s
import growth as g

x, img = s.x, g.img
g.base = s.BASE + 0x40000
g.ring = g.base + 0x1000
sp = x.STACK_TOP-0x800
exchange = s.BASE+0x60000
tls = s.BASE+0x68000
moved = sp+0x1f0
step = x.Machine.step


def tree():
    c = g.machine()
    c.blocks, c.freed = {}, []
    for i,v in enumerate((64,g.ring,0,64)):
        c.memory.write(g.base+8*i,8,v)
    for i in range(1,65):
        c.memory.write(g.ring+16*(i-1),8,20000*i)
        c.memory.write(g.ring+16*(i-1)+8,8,s.double((i-72)/1024))
    for i in range(65,145):
        g.put(c,20000*i,s.double((i-72)/1024))
    assert c.memory.read(g.base+16,8)==2
    return c


class Done(Exception):
    pass


def replay(c, key, changes=None, finish=None):
    visits = []
    result = []
    header = c.memory.bytes_at(g.base,32)
    def observe(cpu, ins):
        pc, m, r = ins.va, cpu.memory, cpu.regs
        if pc==0x3914040 and not visits:
            # Use the parent's account setup only. Enter the exchange caller.
            visits.append(0x2bdfda9)
            r[x.RSP] = sp
            def put(addr,value):
                m.write(addr,8,value)
            put(sp+0x18,exchange)
            put(sp+0x280,0)
            put(sp+0x458,0)
            put(exchange+0x7c8,s.CH)
            put(exchange+0x3ac8,s.BASE+0x65000)
            for offset in (0x7d0,0x3ad0):
                put(exchange+offset,1)
            m.copy(sp+0x300,s.TIME,12)
            m.put_bytes(sp+0x60,header)
            for ptr,n in c.blocks.items():
                m.put_bytes(ptr,c.memory.bytes_at(ptr,n))
            put(tls,tls+0x100)
            put(tls+0x210,tls+0x300)
            put(tls+0x508,4)
            cpu.calls[0x5bbd780] = lambda a: a.regs.__setitem__(x.RAX,tls)
            cpu.real.update([0x44770f0,0x3d9cb20,0x3ebf5a0,0x3914040])
            m.statics[0x64e78a8] = img.relative()[0x64e78a8]
            return 0x2bdfda9
        if pc in (0x44770f0,0x3c6d940,0x3d9cb20,0x3ebf5a0,0x3914040,0x4205370):
            visits.append(pc)
        if pc==0x44770f0:
            assert r[x.R8]==moved and m.bytes_at(moved,32)==header, 'move'
            assert m.bytes_at(sp+0x60,12)==m.bytes_at(s.TIME,12)
        if pc==0x4205370:
            assert m.read(r[x.RSP]+8,8)==moved, 'argument'
        if pc==0x420559d:
            visits.append(pc)
        if pc==0x391419f:
            base = r[x.RSP]+0xc0
            n = m.read(base+16,8)
            addr = m.read(base+8,8)
            assert n<=1 and (not n or m.read(addr,8)==key)
            result.extend([key,n,m.read(addr+24,8) if n else 0,m.read(base+24,8),
                           m.read(s.account(0)+0x48,8),
                           *(m.read(s.pos_base(0)+j,8) for j in (32,40,48))])
            if not finish:
                raise Done
        if finish:
            finish(cpu,ins,result)
        return step(cpu,ins)

    fixture = [([0],[1000000],[0],[(100,[(key,0,100,3,5,-6,7)])])]
    with patch.object(s,'examples',lambda:fixture), patch.object(x.Machine,'step',observe):
        try:
            next(s.interpret(img,changes))
        except Done:
            pass
    assert visits[:7]==[0x2bdfda9,0x44770f0,0x3c6d940,0x3d9cb20,0x3ebf5a0,0x3914040,0x4205370]
    return result, len(visits)-7


if __name__=='__main__':
    c=tree()
    from collections import Counter
    counts=Counter()
    for i in range(290):
        row,depth=replay(c,10000*i)
        counts[depth,row[1]]+=1
        print(*row)
    print("depth,records",sorted(counts.items()))
    assert {k for k,n in counts if n}=={0,1,2}
    assert sum(v for (k,n),v in counts.items() if n)==143
    for va,old,new,label in [(0x2bdfdb4,0x70,0x60,'move'),
                             (0x4477142,0x58,0x50,'argument'),
                             (0x3914180,0x20,0x18,'argument')]:
        assert c.read_code(va,1)==bytes([old])
        try:
            replay(c,20000,{va:new})
        except AssertionError as err:
            assert str(err)==label
            print('rejected',hex(va),old,new,label)
        else:
            raise AssertionError('missed mutation')
