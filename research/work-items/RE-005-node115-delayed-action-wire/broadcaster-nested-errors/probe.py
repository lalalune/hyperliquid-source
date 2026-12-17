"""Inject valid helper error pairs under the borrowed delayed writer."""
from pathlib import Path
import runpy
from types import SimpleNamespace
import struct

here = Path(__file__).resolve().parent
b = SimpleNamespace(**runpy.run_path(str(here.parent/'borrowed-first-errors/probe.py')))
i,s,m = b.i,b.s,b.m
sites = {0x282f593:b.ws, 0x22ec563:b.headers[0], 0x22ec5b3:b.headers[0],
         0x22ec581:b.ws, 0x22ec5d1:b.ws, 0x22ec5a1:0x2277b70, 0x22ec5e5:0x298c640}


def run(flags, stop, kind):
    def evaluate(cpu, mem):
        mem.put_bytes(s.ACT, i.make_record(flags, (0x86).to_bytes(8,'little')))
        mem.put_bytes(b.ser, struct.pack('<Q4B', i.vec, 0, 0, flags >> 1 & 1, flags & 1))
        mem.put_bytes(i.vec, struct.pack('<3Q',4096,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        step,trace = cpu.step,[]
        slot = []
        error = struct.pack('<3Q',1<<63,kind,0xbad11)
        def follow(row):
            if row.va == 0x2755c23:
                assert row.target == 0x282f570
                slot.append(cpu.regs[s.RDI])
            if row.va in sites:
                assert row.op == 'call' and row.target == sites[row.va]
                trace.append((row.va,mem.read(i.vec+16,8)))
                if row.target == b.ws:
                    assert cpu.regs[s.RDI] == b.ser
                elif row.target == b.headers[0]:
                    assert cpu.regs[s.RSI] == b.ser and cpu.regs[s.RDX] == 1
                else:
                    assert slot == [cpu.regs[s.RDI]]
                    if flags&16:
                        assert cpu.regs[s.RSI] == b.ser and cpu.regs[s.RDX] == 0x5ed201
                        assert cpu.regs[s.RCX] == 7 and cpu.regs[m.R8] == s.ACT+294
                    else:
                        assert cpu.regs[s.RSI] == s.ACT+294 and cpu.regs[s.RDX] == b.ser
                if len(trace) == stop:
                    if row.target == b.ws:
                        cpu.regs[m.RAX],cpu.regs[s.RDX] = kind,0xbad11
                    else:
                        mem.put_bytes(cpu.regs[s.RDI],error[8:] if row.target == b.headers[0] else error)
                    return row.next
            return step(row)
        cpu.step = follow
        try:
            cpu.run(b.entry,{s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:b.ser})
        finally:
            cpu.step = step
        status = mem.bytes_at(s.OUT,24 if stop else 8)
        assert status == (error if stop else struct.pack('<Q',2**63+4))
        return mem.bytes_at(i.output,mem.read(i.vec+16,8)),trace,status
    return i.oracle.evaluate(evaluate)


if __name__ == '__main__':
    print('target',i.delayed.TARGET)
    for va in [b.entry,0x282f570,0x22ec540,*sorted(set(sites.values()))]:
        end = i.describe(va)
        if va in (0x282f570,0x22ec540):
            print('body',hex(va),i.code(va,end-va).hex())
    for flags in range(32):
        wire,trace,ok = run(flags,0,0)
        assert len(trace)==3+(flags&1)
        print('wire',flags,wire.hex(),ok.hex())
        for idx,(va,n) in enumerate(trace,1):
            for kind in range(2):
                prefix,steps,status = run(flags,idx,kind)
                assert steps==trace[:idx] and prefix==wire[:n]
                print('failure',hex(va),hex(sites[va]),n,status.hex())
