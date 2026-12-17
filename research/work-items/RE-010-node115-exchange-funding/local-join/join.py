"""Static #115 local worker path, from exchange transfer to exchange return."""
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'serial-transfer'))
from trace import s, x, tls, tree, sp, replay, step

worker = tls+0x100
queue = tls+0x800
slots = tls+0x1000
interpret = s.interpret


def run(c, sizes, key, budget, changes=None):
    events, result, chunks, copies = [], [], [], []
    pairs=[]
    users = [(100+i, [(key,0,100,n,5,-6,7)]) for i,n in enumerate(sizes)]
    def fixture(*args):
        with patch.object(s,'examples',lambda:[([0],[1000000],[0],users)]):
            yield from interpret(*args)

    def observe(cpu, ins, row):
        pc, m, r = ins.va, cpu.memory, cpu.regs
        if pc==0x2bdfdaf:
            cpu.step=dispatch.__get__(cpu)
            cpu.real.update([0x35c3610,0x3b914c0,0x3b8b8c0,0x35c5190])
            for addr,v in [(worker+0x118,queue),(worker+0x120,slots),(worker+0x128,32),
                           (tls+0x508,budget),(tls+0x4f0,1<<32),(s.TOTALS,key),
                           (s.TOTALS+8,1<<63)]:
                m.write(addr,8,v)
            for i in range(len(users)):
                m.write(s.pos_base(i)+72*(i%5)+12,4,1)
            def pop(a):
                assert a.regs[x.RDI]==worker+0x118
                j=m.read(queue+0x108,8)-1
                assert 0<=j<32
                m.write(queue+0x108,8,j)
                a.regs[x.RAX]=m.read(slots+16*j,8)
                a.regs[x.RDX]=m.read(slots+16*j+8,8)
                a.keep_rdx=True
                assert a.regs[x.RAX]==0x371d950
                events.append('pop')
            cpu.calls[0x432bd30]=pop
            heap=iter(range(s.BASE+0xb0000,s.BASE+0x300000,0x2000))
            def alloc(a):
                assert 0<a.regs[x.RDI]<=0x2000
                a.regs[x.RAX]=next(heap)
            def grow(a):
                v=a.regs[x.RDI]
                assert m.read(v,8)==0
                m.write(v,8,4)
                m.write(v+8,8,next(heap))
            def space(a):
                v=a.regs[x.RDI]
                assert a.regs[x.R8] in (72,80,104)
                if not m.read(v,8):
                    m.write(v+8,8,next(heap))
                m.write(v,8,32)
            cpu.slots[0x6355830]=alloc
            cpu.slots[0x43bc210]=grow
            cpu.calls[0x43bd910]=space
        if pc==0x3b914cc:
            r[x.R15]=(-0x488) & ((1<<64)-1)
            r[x.RDX]=worker
            return
        if pc==0x3914040:
            assert r[x.RSI]==s.account(sum(n for _,n in chunks)), "stride"
            chunks.append((r[x.RSI]-s.USERS,r[x.RDX]))
        if pc==0x3b8bc4b:
            pairs.append(m.bytes_at(r[x.RSP]+32,24)+m.bytes_at(r[x.RSP]+0x140,24))
        if pc==0x3ebf72b:
            a=r[x.RSP]+0x88
            assert m.bytes_at(a,48)==pairs.pop(),"pair"
        if pc==0x3d9ccf8:
            assert r[x.RDX]==104*chunks[len(copies)][1],"copy"
            copies.append((r[x.RSI],r[x.RDX]))
        if pc==0x3d6fbe0:
            result.append(m.read(r[x.RDI]-0x60,8))
        if pc==0x2bdfea4:
            assert r[x.RAX]==sp+0x3f0 and r[x.RSP]==sp
            ptr,n=(m.read(r[x.RAX]+j,8) for j in (8,16))
            assert m.read(queue+0x108,8)==0
            assert sum(n for _,n in chunks)==len(users)
            assert len(events)+1==len(chunks)
            assert [n for _,n in copies]==[104*n for _,n in chunks],"copy"
            result.extend([n,m.read(s.TOTALS+8,8),m.read(s.CH+0x138,8)])
            if result[-1]:
                result.append(m.read(m.read(s.CH+0x128,8)+8,1))
            else:
                result.append(0)
            for i in range(n):
                result.extend([m.read(ptr+40,1),m.read(ptr+8,8)])
                ptr+=72
            result.extend(m.read(s.account(i)+0x48,8) for i in range(len(users)))
            raise Finished
    def dispatch(cpu,ins):
        observe(cpu,ins,None)
        if ins.va==0x3b914cc:
            return 0x3b914d7
        return step(cpu,ins)
    class Finished(Exception): pass
    with patch.object(s,'interpret',fixture):
        try: replay(c,key,changes,observe)
        except Finished: pass
    return chunks,events,copies,result

cases=[[3,3],[3,-3],[1,2,-3],[1,2,3,4],[-4,4,1,2],[0,0],[0,-1]]
keys=[20000,1440000,2880000,30000]
if __name__=='__main__':
    c=tree()
    for sizes in cases:
        for key in keys:
            for b in (1,2,4):
                chunks,events,copies,result=run(c,sizes,key,b)
                print(key,b,*sizes,':',*result)
                if key==20000:
                    print('chunks',chunks,'pops',len(events),'copies',[n for _,n in copies])
    for va,old,new,label in [(0x3ebf6bc,152,144,'stride'),(0x3b8bc78,40,32,'pair'),
                             (0x3d9ccf2,104,96,'copy')]:
        assert c.read_code(va,1)==bytes([old])
        try:
            run(c,[3,3],20000,4,{va:new})
        except AssertionError as e:
            assert str(e)==label
            print('rejected',hex(va),old,new,label)
        else:
            raise AssertionError('mutation survived')
