"""Track physical input, job identity, mapper output and reduction order."""
from pathlib import Path
from unittest.mock import patch
from itertools import permutations
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'local-join'))
from join import s,x,worker,queue,slots,tls,sp,tree,replay,interpret,step


class Finished(Exception):
    pass


def run(c, order, sizes, key, changes=None):
    users=[(100+i,[(key,0,100,n,5,-6,7)]) for i,n in enumerate(sizes)]
    def fixture(*args):
        with patch.object(s,'examples',lambda:[([0],[1000000],[0],users)]):
            yield from interpret(*args)
    pending, popped, sums, result, copied = [], [], [], [], []
    def setup(cpu,ins,row):
        if ins.va!=0x2bdfdaf:
            return
        m=cpu.memory
        cpu.step=dispatch.__get__(cpu)
        cpu.real.update([0x35c3610,0x3b914c0,0x3b8b8c0,0x35c5190,0x432bd30])
        for addr,v in [(worker+0x118,queue),(worker+0x120,slots),(worker+0x128,32),
                       (queue+0x100,31),(queue+0x108,31),(tls+0x508,4),
                       (tls+0x4f0,1<<32),(s.TOTALS,key),(s.TOTALS+8,1<<63)]:
            m.write(addr,8,v)
        m.write(worker+0x130,1,1)
        accounts=[m.bytes_at(s.account(i),152) for i in range(len(users))]
        for i,j in enumerate(order):
            m.put_bytes(s.account(i),accounts[j])
            m.write(s.pos_base(i)+72*i+12,4,1)
        ctrl=s.BASE+0x1800
        for j in range(256):
            if m.read(ctrl+j,1)!=255:
                addr=ctrl-8*(j+1)
                m.write(addr,8,order.index(m.read(addr,8)))
        heap=iter(range(s.BASE+0xb0000,s.BASE+0x300000,0x2000))
        def alloc(a):
            assert 0<a.regs[x.RDI]<=0x2000
            a.regs[x.RAX]=next(heap)
        def reserve(a):
            v=a.regs[x.RDI]
            assert m.read(v,8)==0
            m.write(v,8,4)
            m.write(v+8,8,next(heap))
        cpu.slots[0x6355830]=alloc
        cpu.slots[0x43bc210]=reserve
        cpu.calls[0x43bd910]=reserve

    def dispatch(cpu,ins):
        pc,m,r=ins.va,cpu.memory,cpu.regs
        if pc==0x3b914cc:
            r[x.R15]=(-0x488) & ((1<<64)-1)
            r[x.RDX]=worker
            return 0x3b914d7
        if pc==0x3b8b9d7:
            idx=(m.read(queue+0x108,8)&31)
            pending.append((idx,r[x.RBX]))
            assert m.read(slots+16*idx+8,8)==r[x.RBX]
        if pc==0x3b8bace:
            idx,job=pending.pop()
            assert (r[x.RAX],r[x.RDX])==(0x371d950,job),'job'
            popped.append(idx)
        if pc==0x3d9ccf8:
            assert r[x.RDX]==104
            ptr=m.read(r[x.RSI]+32,8)
            copied.append(m.read(ptr+40,1))
        if pc==0x4477240:
            sums.append(m.read(r[x.R14],8))
        if pc==0x3d6fbe0:
            result.append(m.read(r[x.RDI]-0x60,8))
        if pc==0x2bdfea4:
            assert not pending and len(popped)==len(order)-1
            assert m.read(queue+0x100,8)==m.read(queue+0x108,8)==33,'indices'
            assert copied==[i+1 for i in order], 'physical'
            assert r[x.RAX]==sp+0x3f0 and r[x.RSP]==sp
            ptr,n=(m.read(r[x.RAX]+j,8) for j in (8,16))
            assert n==len(order)
            result.extend([n,m.read(s.TOTALS+8,8),m.read(s.CH+0x138,8)])
            result.append(m.read(m.read(s.CH+0x128,8)+8,1) if result[-1] else 0)
            for i in range(n):
                if changes and i==0:
                    print('mutated total and first user',result[0],m.read(ptr+40,1))
                assert m.bytes_at(ptr+40,20)==bytes([i+1])*20,'sorted'
                assert m.read(ptr+8,8)==sums[i],'sum order'
                result.extend([i+1,sums[i]])
                ptr+=72
            result.extend(m.read(s.account(order.index(i))+0x48,8) for i in range(n))
            raise Finished
        return step(cpu,ins)
    with patch.object(s,'interpret',fixture):
        try:
            replay(c,key,changes,setup)
        except Finished:
            return copied,popped,result
    raise AssertionError('no return')


if __name__=='__main__':
    c=tree()
    import growth as g
    c.xmm[0]=s.double(-0.75)
    assert c.run(g.entry,{x.RDI:g.base,x.RSI:20000})==1
    assert g.lookup(c,20000)[0]==s.double(-0.75)
    big=8_000_000_000_000
    for sizes in ([3,3,3,3],[big,big,-big,-big],[-big,-big,big,big],[3,-3,1,-1]):
        for order in permutations(range(4)):
            copied,popped,result=run(c,order,sizes,20000)
            assert popped==[0,31,0]
            print('input',copied,'pops',popped)
            print(*copied,*sizes,':',*result)
    rev=(3,2,1,0)
    for va,old,new,label in [(0x432bd9d,8,0,'job'),(0x3c6d9a9,2,5,'sorted')]:
        assert c.read_code(va,1)==bytes([old])
        try:
            run(c,rev,[big,big,-big,-big],20000,{va:new})
        except AssertionError as e:
            assert str(e)==label
            print('rejected',hex(va),old,new,label)
        else:
            raise AssertionError('mutation survived')
