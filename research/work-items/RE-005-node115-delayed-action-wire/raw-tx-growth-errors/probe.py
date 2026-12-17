"""Offline traces for the borrowed raw transaction action arm."""
from pathlib import Path
import runpy
import struct

env = runpy.run_path(str(Path(__file__).resolve().parent.parent/'broadcaster-nested-errors/probe.py'))
i,s,m,b = (env[k] for k in ('i','s','m','b'))
entry = 0x29aabd0
dispatch = 0x2bce570
payload_ptr = m.HEAP_BASE + 0x180000


def run(flags, data, spare):
    def evaluate(cpu, mem):
        mem.put_bytes(s.ACT, struct.pack('<5Q',0x8e,0x6403fc0,payload_ptr,len(data),0))
        mem.put_bytes(payload_ptr,data)
        mem.put_bytes(b.ser,struct.pack('<Q4B',i.vec,0,0,flags>>1,flags&1))
        mem.put_bytes(i.vec,struct.pack('<3Q',spare+3,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        step,trace = cpu.step,[]
        path=[]
        def follow(row):
            if row.va==0x2bd01c9:
                assert row.target==entry and cpu.regs[s.RSI]==s.ACT+8
                assert mem.bytes_at(cpu.regs[s.RDX],72)==struct.pack('<9Q',0x60dc8a,6,0x459228,8,0x45a144,4,0x459880,8,b.ser)
                path.append(row.va)
            if row.va == 0x29aaca1:
                assert row.target == 0x226b6b0 and cpu.regs[m.R8] == s.ACT+8
            if row.op=='call' and row.target==0x231dc90:
                assert not trace and cpu.regs[s.RSI]==spare+3 and cpu.regs[s.RDX]==i.output
                trace.append(row.va)
                mem.put_bytes(cpu.regs[s.RDI],struct.pack('<3Q',1,0,0))
                return row.next
            return step(row)
        cpu.step=follow
        try:
            cpu.run(dispatch,{s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:b.ser})
            assert path==[0x2bd01c9]
        finally:
            cpu.step=step
        assert mem.bytes_at(i.output,3)==b'XYZ'
        return mem.bytes_at(i.output+3,mem.read(i.vec+16,8)-3),trace,mem.bytes_at(s.OUT,24 if trace else 8)
    return i.oracle.evaluate(evaluate)


if __name__=='__main__':
    print('target',i.delayed.TARGET)
    i.describe(dispatch)
    print("dispatch",i.code(dispatch,42).hex(),i.code(0x60974c+32,4).hex())
    arm=i.code(0x2bd0164,0x6a)
    assert arm[-5]==0xe8 and 0x2bd01ce+int.from_bytes(arm[-4:],'little',signed=True)==entry
    print('arm',hex(0x2bd0164),arm.hex())
    for va,n in [(0x60dc8a,6),(0x459228,8),(0x45a144,4),(0x459880,8),(0x45a158,4),(0x5f174d,11)]:
        print('literal',hex(va),i.code(va,n))
    for va in (entry,0x226b6b0,*b.headers,b.ws,0x25e8220,0x25e7d40):
        end=i.describe(va)
        if va in (entry,0x226b6b0):
            print('body',hex(va),i.code(va,end-va).hex())
    for flags in range(4):
        for n in ([0,1,255,256,65535,65536] if flags<2 else [0,14,15,126,127,32766,32767]):
            data=bytes((13*j+7)%256 for j in range(n))
            payload=data if flags<2 else b'0x'+data.hex().encode()
            wire,trace,status=run(flags,data,len(payload)+64)
            assert not trace and status==struct.pack('<Q',2**63+4) and wire.endswith(payload)
            head=wire[:len(wire)-len(payload)]
            print('wire',flags,n,head.hex())
            for spare in sorted(set(range(len(head))) | {len(head),len(wire)-1}):
                if spare>=len(wire):
                    continue
                prefix,(site,),status=run(flags,data,spare)
                assert prefix==wire[:len(prefix)] and len(prefix)<=spare
                print('fail',spare,hex(site),len(prefix),status.hex())
