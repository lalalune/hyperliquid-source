"""Join the moved compact rates to the serial settlement and return vector."""
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
parent=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(parent/'paired-ledgers'),str(parent/'serial-transfer')]
from check import t
import trace as serial
from trace import s,x,sp,Done
node=s.BASE+0x6a000
allocations={40:node,320:node+0x100,288:s.FLAT,232:node+0x400}

def payment(outer,key,mode,fault,changes):
    data=[]
    vector=[]
    address=outer.regs[t.x.R8]
    view=SimpleNamespace(memory=outer.memory,blocks={t.shared:1024})
    def observe(cpu,ins,result):
        m,r,pc=cpu.memory,cpu.regs,ins.va
        pos=s.pos_base(0)
        if pc==0x2bdfdaf:
            cpu.step=x.Machine.step.__get__(cpu)
            cpu.real.update([0x35c3610,0x4551d60])
            m.write(s.TOTALS,8,key)
            m.write(s.TOTALS+8,8,1<<63)
            m.write(pos+12,4,1)
            m.write(pos+8,1,mode)
            m.write(pos+24,8,3 if mode==0 else -3)
            m.write(pos+40,8,s.MAX-1)
            m.write(pos+48,8,s.MIN+1)
            m.write(s.CH+0x158,8,6 if fault==1 else 7)
            m.write(s.CH+0x148,8,7)
            for i in range(7):
                m.write(s.ORACLE+32+96*i,8,1000000 if i!=6 else s.MAX)
            if fault:
                m.write(s.account(0)+24,8,2)
                m.write(s.account(0)+32,8,2)
                for i,v in enumerate((6,0,9,2,11,12,13)):
                    m.write(pos+72+8*i,8,v)
            def alloc(a):
                a.regs[x.RAX]=allocations[a.regs[x.RDI]]
            cpu.slots[0x6355830]=alloc
            def grow(a):
                v=a.regs[x.RDI]
                assert m.read(v,8)==0
                m.write(v,8,4)
                m.write(v+8,8,s.MAPPED)
            cpu.slots[0x43bc210]=grow
            def reserve(a):
                v=a.regs[x.RDI]
                assert a.regs[x.R8]==104 and m.read(v,8)==0
                m.write(v,8,4)
                m.write(v+8,8,s.ROWS)
            cpu.calls[0x43bd910]=reserve
        if pc not in (0x2bdfea4,0x4205d91,0x4205d82):
            return
        kind={0x2bdfea4:0,0x4205d91:1,0x4205d82:2}[pc]
        assert kind==fault
        if kind:
            out=r[x.RSP]+0x40
            assert [m.read(pos+72+j,8) for j in (16,32,40,48)]==[9,11,12,13]
        else:
            out=sp+0x3f0
            assert r[x.RAX]==out and r[x.RSP]==sp
            vector.append(m.bytes_at(out,24))
        ptr,n=m.read(out+8,8),m.read(out+16,8)
        assert n<=1
        if n:
            assert m.bytes_at(ptr+40,20)==bytes([1])*20
            assert m.bytes_at(ptr+60,12)==m.bytes_at(s.TIME,12)
        if kind:
            if n:
                print("pending",key,mode,kind,*(m.read(ptr+j,8) for j in range(0,40,8)))
            n=0  # No returned vector on fault. Pending records logged separately.
        data.extend([kind,n,*(m.read(ptr+j,8) if n else 0 for j in range(0,40,8)),
                     m.read(s.account(0)+72,8),*(m.read(pos+j,8) for j in (16,32,40,48)),
                     m.read(s.TOTALS+8,8),m.read(s.CH+0x138,8)])
        raise Done
    with patch.object(serial.g,'base',address):
        serial.replay(view,key,changes,observe)
    assert data
    return data,vector

def run(key,mode,stop,kind,changes=None):
    events=[]
    fragment=t.fragment
    def enter(c,pc,*args):
        if pc==0x2bdfbb8:
            import struct
            c.memory.put_bytes(t.STACK+0x300,struct.pack('<III',*s.STAMP))
            # Start with an empty reserved buffer. Check the original model
            # against the actual insert and pass the latter storage onward.
            builder=serial.g.machine(changes)
            builder.real.update([0x24bb830,0x24dc9b0])
            for j,v in enumerate([64,t.shared,0,0]):
                builder.memory.write(serial.g.base+8*j,8,v)
            keys=[]
            shadow={}
            def insert(cpu):
                k=cpu.regs[t.x.RSI]
                bits=cpu.xmm[0] & t.MAX
                builder.xmm[0]=bits
                tag=builder.run(0x2dc13a0,{x.RDI:serial.g.base,x.RSI:k})
                assert tag==int(k in keys),"tag"
                keys.append(k)
                shadow[k]=bits
                head=builder.memory.read(serial.g.base+16,8)
                assert head==63 and builder.memory.read(serial.g.base+24,8)==len(shadow),'head'
                for j,value in shadow.items():
                    src=t.shared+16*((head+j)%64)
                    assert builder.memory.read(src,8)==j and builder.memory.read(src+8,8)==value,'insert'
                assert cpu.regs[t.x.RDI]==t.STACK+96
                if (key,mode,stop)==(0,0,2):
                    print('insert',k,bits,tag,head,len(shadow))
                cpu.memory.put_bytes(t.STACK+96,builder.memory.bytes_at(serial.g.base,32))
                cpu.memory.put_bytes(t.shared,builder.memory.bytes_at(t.shared,1024))
            c.calls[0x2dc13a0]=insert

            release=c.slots[0x635de30]
            def settle(cpu):
                i,rem=divmod(cpu.regs[t.x.RSI]-t.CH,1296)
                assert not rem and i in (0,1)
                assert cpu.memory.bytes_at(cpu.regs[t.x.RCX],12)==struct.pack('<III',*s.STAMP)
                assert keys==[*range(7),*range(4)]
                assert cpu.memory.bytes_at(cpu.regs[t.x.R8],32)==builder.memory.bytes_at(serial.g.base,32)
                data,vector=payment(cpu,key,mode^i,kind if i==stop else 0,changes)
                events.extend([i,*data])
                if not vector:
                    raise t.Stop
                cpu.memory.put_bytes(cpu.regs[t.x.RDI],vector[0])
            def free(cpu):
                if cpu.regs[t.x.RDI]==t.missing:
                    return release(cpu)
                assert [cpu.regs[k] for k in (t.x.RDI,t.x.RSI,t.x.RDX)]==[s.FLAT,288,0],'cleanup'
                events.append('free')
            c.slots.update({0x44770f0:settle,0x635de30:free})
        return fragment(c,pc,*args)
    with patch.object(t,'fragment',enter):
        result=t.case(0,7,stop,changes)
    return [key,mode,stop,kind,*events,*result[result.index('lengths'):]]

if __name__=='__main__':
    for k in range(6):
        for mode in (0,1):
            for stop,kind in [(2,0),(0,1),(0,2),(1,1),(1,2)]:
                print(*run(k,mode,stop,kind))
    for va,old,new,stop in [(0x24bb875,0x73,0x77,0),(0x420579f,24,32,0),(0x447745f,1,0,2),(0x2bdfebc,3,2,2)]:
        assert t.img.blob[t.img.offset(va)]==old
        args=(0,0,stop,int(stop==0))
        try:
            bad=run(*args,{va:new})
        except AssertionError as e:
            assert str(e)==('head' if va==0x24bb875 else 'cleanup')
            bad=str(e)
        assert bad!=run(*args)
        print('detected',hex(va),old,new,bad)
