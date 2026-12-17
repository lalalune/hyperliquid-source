"""Model the #115 Address FDE with a synthetic serializer and injected child returns."""
from pathlib import Path
import runpy
import struct

env=runpy.run_path(str(Path(__file__).resolve().parent.parent/'broadcaster-nested-errors/probe.py'))
i,s,m,b=(env[k] for k in ('i','s','m','b'))
entry=0x2277b70


def sample(name,kind,data):
    def evaluate(cpu,mem):
        mem.put_bytes(s.ACT,data)
        mem.put_bytes(s.ACT+64,name)
        mem.put_bytes(b.ser,struct.pack('<Q4B',i.vec,0,0,0,0))
        mem.put_bytes(i.vec,struct.pack('<3Q',4096,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        calls=[]
        step=cpu.step
        def trace(row):
            if row.va in (0x2277bd0,0x2277c29):
                assert mem.bytes_at(cpu.regs[s.RDI],42)==bytes(42)
                assert [cpu.regs[r] for r in (s.RSI,s.RDX,s.RCX,m.R8)]==[42,s.ACT,20,0]
                calls.append(row.va)
            if row.va==0x2277bdc:
                assert row.target==b.ws and cpu.regs[s.RDI]==b.ser
                assert mem.bytes_at(cpu.regs[s.RSI],cpu.regs[s.RDX])==b'0x'+data.hex().encode()
                calls.append(row.va)
                if kind!=2:
                    cpu.regs[m.RAX],cpu.regs[s.RDX]=kind,0xbad11
                    return row.next
            return step(row)
        cpu.step=trace
        try:
            cpu.run(entry,{s.RDI:s.OUT,s.RSI:b.ser,s.RDX:s.ACT+64,s.RCX:len(name),m.R8:s.ACT})
        finally:
            cpu.step=step
        ext=name==b'_ExtStruct'
        assert calls==([0x2277c29] if ext else [0x2277bd0,0x2277bdc])
        expected=([2**63+2,0x5f3c3c,14] if ext else
                  [2**63+4] if kind==2 else [2**63,kind,0xbad11])
        status=mem.bytes_at(s.OUT,len(expected)*8)
        assert status==struct.pack('<'+'Q'*len(expected),*expected)
        wire=mem.bytes_at(i.output,mem.read(i.vec+16,8))
        assert wire==b'XYZ'+(b'\xd9\x2a0x'+data.hex().encode() if not ext and kind==2 else b'')
        return status,wire
    return i.oracle.evaluate(evaluate)


if __name__=='__main__':
    print('target',i.delayed.TARGET)
    for va in (entry,0x22ec540,b.ws,0x2eabb50,0x298c640):
        end=i.describe(va)
        if va==entry:
            print('body',i.code(va,end-va).hex())
    for name in [b'Address',b'_ExtStruct',b'_ExtStruc',b'_ExtStructX',b'XExtStruct',b'_ExtStrucx']:
        for data in [bytes(20),bytes(range(20)),bytes([255])*20]:
            for kind in range(3):
                st,out=sample(name,kind,data)
                print('case',name.decode(),kind,data.hex(),st.hex(),out.hex())
