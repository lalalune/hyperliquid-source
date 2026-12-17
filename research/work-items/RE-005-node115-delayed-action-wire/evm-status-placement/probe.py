"""Static Evm child boundary traces with synthetic CPU feature responses."""
from pathlib import Path
import runpy
import struct

env=runpy.run_path(str(Path(__file__).resolve().parent.parent/'broadcaster-nested-errors/probe.py'))
i,s,m,b=(env[k] for k in ('i','s','m','b'))
entry=0x298c640


def sample(route,kind,data):
    def evaluate(cpu,mem):
        mem.put_bytes(s.ACT,data)
        mem.put_bytes(b.ser,struct.pack('<Q4B',i.vec,0,0,route!=0,0))
        mem.put_bytes(i.vec,struct.pack('<3Q',4096,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        calls=[]
        step=cpu.step
        def trace(row):
            if row.va==entry+0x4a:
                cpu.regs[m.RAX]=[0,1,512,0,0][route]
                return row.next
            if row.va==entry+0xd3:
                calls.append('detect')
                cpu.regs[m.RAX]=512 if route==4 else 1
                return row.next
            if row.va==entry+0xf4:
                assert row.target==0x2a31790 and cpu.regs[s.RDI]==s.ACT and cpu.regs[s.RSI]==32
                calls.append('ssse3')
                mem.put_bytes(cpu.regs[s.RDX],data.hex().encode())
                return row.next
            if row.va in (entry+0xbf,entry+0x106):
                assert row.target==(b.ws if route else 0x25e8220)
                assert cpu.regs[s.RDI]==b.ser
                assert mem.bytes_at(cpu.regs[s.RSI],cpu.regs[s.RDX])==(b'0x'+data.hex().encode() if route else data)
                calls.append('string' if route else 'binary')
                if kind!=2:
                    cpu.regs[m.RAX],cpu.regs[s.RDX]=kind,0xbad11
                    return row.next
            return step(row)
        cpu.step=trace
        try:
            cpu.run(entry,{s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:b.ser})
        finally:
            cpu.step=step
        assert calls==[['binary'],['string'],['ssse3','string'],['detect','string'],['detect','ssse3','string']][route]
        expected=[2**63+4] if kind==2 else [2**63,kind,0xbad11]
        status=mem.bytes_at(s.OUT,len(expected)*8)
        assert status==struct.pack('<'+'Q'*len(expected),*expected)
        wire=mem.bytes_at(i.output,mem.read(i.vec+16,8))
        payload=b'\xd9\x420x'+data.hex().encode() if route else b'\xc4\x20'+data
        assert wire==b'XYZ'+(payload if kind==2 else b'')
        return status,wire,','.join(calls)
    return i.oracle.evaluate(evaluate)


if __name__=='__main__':
    print('target',i.delayed.TARGET)
    for va in (entry,0x22ec540,b.ws,0x25e8220,0x2a31790,0x5cadd50,0x5cae3e0):
        end=i.describe(va)
        if va==entry:
            print('body',i.code(va,end-va).hex())
    for route in range(5):
        for data in [bytes(32),bytes([255])*32]+[bytes(range(x,x+32)) for x in range(0,256,32)]:
            for kind in range(3):
                st,out,calls=sample(route,kind,data)
                print('case',route,kind,data.hex(),st.hex(),out.hex(),calls)
