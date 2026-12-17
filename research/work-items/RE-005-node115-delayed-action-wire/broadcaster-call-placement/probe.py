"""Static #115 projection at the borrowed broadcaster boundary."""
import runpy
from pathlib import Path
from types import SimpleNamespace

here = Path(__file__).resolve().parent
b = SimpleNamespace(**runpy.run_path(str(here.parent/'borrowed-first-errors/probe.py')))
i, s, m = b.i, b.s, b.m
entry = 0x282f570


def sample(flags, fail):
    def evaluate(cpu, mem):
        native = i.make_record(flags, bytes(8))
        mem.put_bytes(s.ACT, native)
        mem.put_bytes(b.ser, b.struct.pack('<Q4B', i.vec, 0, 0, flags >> 1 & 1, flags & 1))
        mem.put_bytes(i.vec, b.struct.pack('<3Q',4096,i.output,3))
        mem.put_bytes(i.output,b'XYZ')
        step = cpu.step
        sites = []
        def follow(row):
            if row.va == 0x282f593:
                assert row.target == b.ws and cpu.regs[s.RSI] == 0x5f6ec5
                assert cpu.regs[s.RDX] == 11 and cpu.regs[s.RDI] == b.ser
                sites.append('key')
                if fail in (0,1):
                    cpu.regs[m.RAX],cpu.regs[s.RDX] = fail,0xbad11
                    return row.next
            if row.va == 0x282f5ac:
                assert row.target == 0x22ec540
                assert (cpu.regs[s.RDI],cpu.regs[s.RSI],cpu.regs[s.RDX]) == (s.OUT,s.ACT+293,b.ser)
                sites.append('variant')
            if row.va in (0x22ec563,0x22ec5b3) and fail == 3:
                assert row.target == 0x25e7670
                mem.put_bytes(cpu.regs[s.RDI],b.struct.pack('<QQ',1,0xbad07))
                return row.next
            return step(row)
        cpu.step = follow
        try:
            cpu.run(entry,{s.RDI:s.OUT,s.RSI:b.ser,s.RDX:s.ACT+293})
        finally:
            cpu.step = step
        n = mem.read(i.vec+16,8)
        status = mem.bytes_at(s.OUT,24)
        expected = ['key'] if flags&1 else []
        if fail >= 2:
            expected.append('variant')
        assert sites == expected
        if fail == 2:
            assert mem.read(s.OUT,8) == 2**63+4
        else:
            assert status == b.struct.pack('<QQQ',1<<63,fail%2,0xbad07 if fail==3 else 0xbad11)
        print('case',flags,fail,mem.bytes_at(i.output,n).hex(),status[:8 if fail==2 else 24].hex(),','.join(sites))
    i.oracle.evaluate(evaluate)


if __name__ == '__main__':
    print('target',i.delayed.TARGET)
    for va in [b.entry,entry,b.ws,0x22ec540,0x25e7670]:
        end = i.describe(va)
        if va in [entry,0x22ec540]:
            print('target-body',hex(va),i.code(va,end-va).hex())
    print('caller',hex(0x2755c23),i.code(0x2755c23,5).hex())
    for flags in (0,1,2,3,16,17,18,19):
        for fail in range(0 if flags&1 else 2,4):
            sample(flags,fail)
