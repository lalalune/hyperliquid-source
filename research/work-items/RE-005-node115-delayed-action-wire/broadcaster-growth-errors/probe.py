"""Trace growth failures through the borrowed delayed record, offline only."""
from pathlib import Path
import runpy
import struct

env = runpy.run_path(str(Path(__file__).resolve().parent.parent/'broadcaster-nested-errors/probe.py'))
i,s,m,b = (env[k] for k in ('i','s','m','b'))
grow = 0x231dc90


def run(flags, spare):
    def evaluate(cpu, mem):
        mem.put_bytes(s.ACT, i.make_record(flags, (0x86).to_bytes(8,'little')))
        mem.put_bytes(b.ser, struct.pack('<Q4B', i.vec, 0, 0, flags >> 1 & 1, flags & 1))
        mem.put_bytes(i.vec, struct.pack('<3Q',4096,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        step,trace = cpu.step,[]
        def follow(row):
            if row.va == 0x2755c23:
                assert row.target == 0x282f570
                base = mem.read(i.vec+16,8)
                trace.append(base)
                mem.put_bytes(i.vec,struct.pack('<Q',base+spare))
            if row.op == 'call' and row.target == grow:
                assert len(trace)==1 and cpu.regs[s.RSI]==trace[0]+spare
                assert cpu.regs[s.RDX]==i.output
                trace.append(row.va)
                mem.put_bytes(cpu.regs[s.RDI],struct.pack('<3Q',1,0,0))
                return row.next
            return step(row)
        cpu.step = follow
        try:
            cpu.run(b.entry,{s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:b.ser})
        finally:
            cpu.step = step
        status = mem.bytes_at(s.OUT,24 if len(trace)>1 else 8)
        return mem.bytes_at(i.output,mem.read(i.vec+16,8)),trace,status
    return i.oracle.evaluate(evaluate)


if __name__=='__main__':
    print('target',i.delayed.TARGET)
    for va in (b.entry,0x282f570,0x22ec540,0x298c640,0x2277b70,b.ws,b.headers[0],0x25e8220,0x25e7d40):
        end=i.describe(va)
        if va in (b.ws,b.headers[0],0x25e8220,0x25e7d40):
            print('body',hex(va),i.code(va,end-va).hex())
    for flags in (0,1,2,3,16,17):
        wire,(base,),ok=run(flags,256)
        assert ok==struct.pack('<Q',2**63+4)
        print('wire',flags,base,wire.hex())
        for spare in range(len(wire)-base):
            prefix,(start,site),status=run(flags,spare)
            assert start==base and prefix==wire[:len(prefix)] and len(prefix)<=base+spare
            print('fail',spare,hex(site),len(prefix),status.hex())
