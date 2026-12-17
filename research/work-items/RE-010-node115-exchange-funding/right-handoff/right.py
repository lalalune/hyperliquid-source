"""Replay a queued right closure on an isolated stack before owner completion."""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'queue-order'))
import order as o
from order import x, s, step, tree, worker, tls
import growth as g


def handoff(c, order, sizes, state=0, changes=None, extra=None):
    jobs, events = [], []
    def observe(cpu, ins):
        pc, m, r = ins.va, cpu.memory, cpu.regs
        if extra:
            extra(cpu, pc, jobs)
        if pc == 0x3b8bace and not jobs and not events:
            job = r[x.RDX]
            if m.read(job+0x38,8) == s.account(2):
                assert r[x.RAX] == 0x371d950 and job == r[x.RSP]+0x48
                assert m.read(job,8) == m.read(job+0x60,8) == 0
                assert m.read(job+0x70,1) == 0
                m.write(job+0x60,8,state)
                jobs.append((job,r.copy(),cpu.xmm.copy()))
                r[x.RSP] = x.STACK_TOP-0x8000
                cpu.push(0x3b8bab0)
                r[x.RDI] = job
                return r[x.RAX]
        if pc == 0x371d9b4:
            assert m.read(jobs[0][0]+0x20,8)==0,'take'
            assert (r[x.RSI],r[x.RDX],r[x.R9])==(2,1,s.account(2)),'split'
        if pc == 0x371d9d1:
            events.append(m.bytes_at(r[x.RSP]+0x20,24))
        if pc == 0x371da6d:
            job = jobs[0][0]
            assert m.read(job,8)==1 and m.bytes_at(job+8,24)==events[0],'publish'
        if pc == 0x371da71:
            assert r[x.RAX]==state and m.read(jobs[0][0]+0x60,8)==3,'signal'
        if pc == 0x371daac:
            job, regs, xmm = jobs[0]
            target = step(cpu,ins)
            assert r[x.RSP]==x.STACK_TOP-0x8000
            cpu.regs, cpu.xmm = regs,xmm
            return target
        if pc == 0x3b8bb50:
            assert r[x.RSP]+0x48==jobs[0][0]
            events.append(m.bytes_at(r[x.RSP]+32,24)+events[0])
        if pc == 0x3ebf72b and len(events)==2:
            assert m.bytes_at(r[x.RSP]+0x88,48)==events[1],'consume'
            events.append(True)
        return step(cpu,ins)
    with patch.object(o,'step',observe):
        res=o.run(c,order,sizes,20000,changes)
    assert len(events)==3 and len(jobs)==1
    return res,events[1].hex()


def setup():
    c=tree()
    c.xmm[0]=s.double(-0.75)
    assert c.run(g.entry,{x.RDI:g.base,x.RSI:20000})==1
    assert g.lookup(c,20000)[0]==s.double(-0.75)
    return c


if __name__=='__main__':
    c=setup()
    big=8_000_000_000_000
    for sizes in ([3,3,3,3],[big,big,-big,-big],[-big,-big,big,big],[3,-3,1,-1]):
        for order in o.permutations(range(4)):
            local=o.run(c,order,sizes,20000)
            state=order[0]%2
            remote,pair=handoff(c,order,sizes,state)
            assert local==remote
            copied,popped,result=remote
            print('prior',state,'pair',pair,'slots',*popped)
            print(*copied,*sizes,':',*result)
    for va,old,new,label in [(0x371d97d,32,40,'take'),(0x371d9ab,1,0,'split'),
                             (0x371da43,24,16,'publish'),(0x371da69,3,2,'signal'),
                             (0x3b8bbba,40,32,'consume')]:
        assert c.read_code(va,1)==bytes([old]),hex(va)
        try:
            handoff(c,order,sizes,changes={va:new})
        except AssertionError as e:
            assert str(e)==label
            print('rejected',hex(va),old,new,label)
        else:
            raise AssertionError('mutation survived')
