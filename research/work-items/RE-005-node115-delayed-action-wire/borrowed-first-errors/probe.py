"""Borrowed DelayedAction. Reuse the inline fixture and static x86 model."""
import runpy
from pathlib import Path
from types import SimpleNamespace

base = Path(__file__).resolve().parent.parent
i = SimpleNamespace(**runpy.run_path(str(base / 'inline-writer-errors/probe.py')))
s, m, struct = i.s, i.m, i.struct
entry = i.delayed.BORROWED
ser = s.ACT + 0x500
ws, uint = 0x25e8750, 0x25e9c70
headers = (0x25e7670, 0x25e7940)
end = i.image.exact_fde(entry)[1]


def run(native, flags, stop=0):
    def evaluate(cpu, mem):
        mem.put_bytes(s.ACT, native)
        mem.put_bytes(ser, struct.pack('<Q4B', i.vec, 0, 0, flags >> 1 & 1, flags & 1))
        mem.put_bytes(i.vec, struct.pack('<3Q', 4096, i.output, 3))
        mem.put_bytes(i.output, b'XYZ')
        trace = []
        step = cpu.step

        def follow(row):
            if row.op == 'call' and entry <= row.va < end:
                target = row.target
                arg = '-'
                if target == 0x2bce570:
                    assert cpu.regs[s.RSI] == s.ACT+16 and cpu.regs[s.RDX] == ser
                if target == ws:
                    arg = 's'+mem.bytes_at(cpu.regs[s.RSI],cpu.regs[s.RDX]).hex()
                if target in (*headers, uint):
                    arg = 'u'+str(cpu.regs[s.RDX])
                trace.append((row.va,target,mem.read(i.vec+16,8),arg))
                if len(trace) == stop:
                    if target == ws:
                        cpu.regs[m.RAX],cpu.regs[s.RDX] = 0xbad07,0xbad11
                    else:
                        small = target in (*headers, uint)
                        mem.put_bytes(cpu.regs[s.RDI], i.error[8:] if small else i.error)
                    return row.next
            return step(row)
        cpu.step = follow
        try:
            cpu.run(entry, {s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:ser})
        finally:
            cpu.step = step
        return mem.bytes_at(i.output,mem.read(i.vec+16,8)),mem.bytes_at(s.OUT,24),trace
    return i.oracle.evaluate(evaluate)


if __name__ == '__main__':
    print('target',i.delayed.TARGET)
    i.describe(entry)
    print('code',hex(entry),i.code(entry,end-entry).hex())
    sites = set()
    for flags in range(32):
        native = i.make_record(flags, (0x86).to_bytes(8,'little'))
        wire,status,trace = run(native,flags)
        other,ok,short = i.run(native,flags)
        assert wire == other and status[:8] == ok[:8] == (2**63+4).to_bytes(8,'little')
        assert len(trace)-len(short) == 2+3*(flags&1)
        print('wire',flags,wire.hex())
        for j,(va,target,n,arg) in enumerate(trace,1):
            prefix,result,calls = run(native,flags,j)
            assert calls == trace[:j] and prefix == wire[:n] and result == i.error,(hex(va),result.hex())
            sites.add(target)
            print('stop',hex(va),hex(target),n,arg,result.hex())
    for target in sorted(sites):
        i.describe(target)
