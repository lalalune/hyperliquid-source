"""Follow a real serial chunk through collection and residual adjustment."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'serial-transfer'))
from trace import s,x,sp,tree,replay,Done

node=s.BASE+0x6a000
allocations={40:node,320:node+0x100,288:s.FLAT,232:node+0x400}

def collect(c,key,patch=None):
    events=[]
    def finish(cpu,ins,result):
        m,r,pc=cpu.memory,cpu.regs,ins.va
        if pc==0x2bdfdaf:
            # Replace parent phase-specific observers, retaining trace.replay.
            cpu.step=x.Machine.step.__get__(cpu)
            cpu.real.add(0x35c3610)
            m.write(s.TOTALS,8,key)
            m.write(s.TOTALS+8,8,1<<63)
            m.write(s.pos_base(0)+12,4,1)
            def alloc(a):
                size=a.regs[x.RDI]
                assert size not in events
                events.append(size)
                a.regs[x.RAX]=allocations[size]
            cpu.slots[0x6355830]=alloc
            def release(a):
                addr=a.regs[x.RDI]
                if addr in (node,s.MAPPED):
                    events.append(("free",a.regs[x.RSI]))
            cpu.slots[0x635de30]=release
            def grow(a):
                v=a.regs[x.RDI]
                assert m.read(v,8)==0
                m.write(v,8,4)
                m.write(v+8,8,s.MAPPED)
            cpu.slots[0x43bc210]=grow
            def space(a):
                v=a.regs[x.RDI]
                assert a.regs[x.R8]==104 and m.read(v,8)==0
                m.write(v,8,4)
                m.write(v+8,8,s.ROWS)
            cpu.calls[0x43bd910]=space
        if pc==0x3ebf645:
            assert m.read(node+8,8)==s.MAPPED and m.read(node+16,8)==1,'chunk'
        if pc==0x3d9ccf8:
            assert [r[k] for k in (x.RDI,x.RSI,x.RDX)]==[s.ROWS,s.MAPPED,104],'copy'
            events.append('copy')
        if pc==0x3d9ccfe:
            assert m.bytes_at(s.ROWS,104)==m.bytes_at(s.MAPPED,104)
        if pc==0x3d6fbe0:
            assert m.read(r[x.RDI]-0x60,8)==result[3],'sum'
            events.append('sum')
        if pc==0x2bdfea4:
            out=sp+0x3f0
            assert r[x.RAX]==out and r[x.RSP]==sp
            ptr,n=m.read(out+8,8),m.read(out+16,8)
            assert n==result[1] and ptr==(s.FLAT if n else 8)
            if n:
                assert m.bytes_at(ptr+40,20)==bytes([1])*20
                assert m.bytes_at(ptr+60,12)==m.bytes_at(s.TIME,12)
            touched=m.read(s.CH+0x138,8)
            if touched:
                assert touched==1 and m.bytes_at(m.read(s.CH+0x128,8)+8,20)==bytes([1])*20
            result.extend([*(m.read(ptr+j,8) if n else 0 for j in range(0,40,8)),
                           m.read(s.account(0)+0x48,8),m.read(s.TOTALS+8,8),touched,
                           *(m.read(s.pos_base(0)+j,8) for j in (32,40,48))])
            raise Done
    row,_=replay(c,key,patch,finish)
    assert events[:6]==[40,('free',40),'copy',('free',416),320,'sum']
    return [row[0],row[1],row[3],*row[8:]],events

c=tree()
from collections import Counter
counts=Counter()
for i in range(290):
    row,events=collect(c,10000*i)
    counts[tuple(events)]+=1
    print(*row)
print('events',counts)
for va,old,new,label in [(0x35c3662,16,24,'chunk'),(0x3d9ccf2,104,96,'copy')]:
    assert c.read_code(va,1)==bytes([old])
    try:
        collect(c,20000,{va:new})
    except AssertionError as err:
        assert str(err)==label
        print('rejected',hex(va),old,new,label)
    else:
        raise AssertionError('mutation accepted')
assert c.read_code(0x447745f,1)==b'\x01'
good,_=collect(c,20000)
bad,_=collect(c,20000,{0x447745f:0})
assert good[:8]==bad[:8] and good[8:11]!=bad[8:11]
print('adjustment disabled',hex(0x447745f),good,bad)
