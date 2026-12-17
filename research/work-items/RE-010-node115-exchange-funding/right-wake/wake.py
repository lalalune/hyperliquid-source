"""Observe the completion signal up to, but never across, a host syscall."""
import sys
from pathlib import Path
from itertools import product
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'right-handoff'))
from right import setup, handoff, x, tls, worker, g

table=tls+0x3000
registry=tls+0x300
counter=registry+0x1f0
initial=(1<<32)+(3<<16)+2
rel=g.img.relative()[0x64dfe90]
assert rel==0x6500090


class Fault(Exception):
    pass


def case(c,state,index,waiting,seq,rc,changes=None):
    record=table+index*128
    enters, calls, returns = [], [], []
    def syscall(cpu):
        r,m=cpu.regs,cpu.memory
        assert (r[x.RDI],r[x.RSI],r[x.RDX],r[x.RCX])==(202,record+8,129,1),'wake'
        assert m.read(record,4)==1 and m.read(record+5,1)==0
        assert m.read(counter,8)==initial
        calls.append(m.read(record+8,4))
        r[x.RAX]=rc
    def observe(cpu,pc,jobs):
        r,m=cpu.regs,cpu.memory
        if pc==0x3b8b8c0:
            m.write(worker+0x100,8,index)
        if pc==0x371da44:
            assert m.read(jobs[0][0]+0x68,8)==index
            cpu.real.add(0x5bc0de0)
            m.statics[0x64dfe90]=rel
            m.statics[rel]=0
            m.statics[0x64e06b8]=0x64e06b8
            cpu.slots[0x64e06b8]=syscall
            m.write(registry+0x1e0,8,table)
            m.write(registry+0x1e8,8,4)
            m.write(counter,8,initial)
            m.put_bytes(table,bytes([0x55])*512)
            if index<4:
                m.write(record,8,waiting<<40)
                m.write(record+8,4,seq)
        if pc==0x5bc0de0:
            assert (r[x.RDI],r[x.RSI])==(registry+0x1d8,index)
            assert m.read(jobs[0][0]+0x60,8)==3
            enters.append(1)
        if pc==0x5bc0f3a:
            assert (r[x.RDI],r[x.RSI],r[x.RDX])==(index,4,0x64bda98)
            assert m.read(counter,8)==initial and not calls
            raise Fault
        if pc==0x5bc0e0f:
            assert r[x.RBX]==record,'stride'
        if pc==0x5bc0ea4:
            returns.append(r[x.RAX])
        if pc==0x371daac:
            assert m.read(record,4)==0
            assert all(m.bytes_at(table+i*128,128)==bytes([0x55])*128
                       for i in range(4) if i!=index)
            out.extend([len(enters),len(calls),*calls,*(returns or [2]),
                        m.read(record+5,1),m.read(record+8,4),m.read(counter,8)])
    out=[]
    try:
        result,pair=handoff(c,(3,2,1,0),[3,-3,1,-1],state,changes,observe)
    except Fault:
        assert index>=4 and state==2
        return ['bounds',index,4]
    assert index<4
    assert result==baseline
    return out


if __name__=='__main__':
    c=setup()
    baseline=handoff(c,(3,2,1,0),[3,-3,1,-1])[0]
    print('baseline',baseline)
    for args in product(range(3),(0,3),range(2),(0,4294967295),range(2)):
        print(*args,':',*case(c,*args))
    for i in (4,2**64-1):
        print(2,i,1,0,1,':',*case(c,2,i,1,0,1))
    for va,old,new,label in [(0x5bc0e03,7,6,'stride'),(0x5bc0e5b,129,128,'wake')]:
        assert c.read_code(va,1)==bytes([old])
        try:
            case(c,2,3,1,0,1,{va:new})
        except AssertionError as e:
            assert str(e)==label
            print('rejected',hex(va),old,new,label)
        else:
            raise AssertionError('mutation survived')
    for va,old,new in [(0x5bc0e54,8,12),(0x5bc0e70,24,32)]:
        assert c.read_code(va,1)==bytes([old])
        altered=case(c,2,3,1,0xffffffff,0,{va:new})
        assert altered!=case(c,2,3,1,0xffffffff,0)
        print('diverged',hex(va),old,new,*altered)
