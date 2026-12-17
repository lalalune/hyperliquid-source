"""Trace the inline delayed serializer; inject one failed return at a time."""
import hashlib
from pathlib import Path
import struct
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import runpy
from types import SimpleNamespace
delayed = SimpleNamespace(**runpy.run_path(str(here.parent/"verify.py")))

s = delayed.signing
m = s.model
entry = delayed.INLINE
image = m.load_image(expected=delayed.TARGET)
oracle = s.Oracle(image)
vec = s.ACT + 0x600
output = m.HEAP_BASE + 0x200000
ws, uint = 0x25e8bf0, 0x25e9f10
child = 0x2bcbbf0
error = struct.pack('<3Q', 1 << 63, 0xbad07, 0xbad11)


def code(start, n):
    off = image.offset(start)
    return image.blob[off:off+n]


def describe(start):
    _, end = image.exact_fde(start)
    print('fde', hex(start), hex(end), end-start, hashlib.sha256(code(start,end-start)).hexdigest())
    return end


end = image.exact_fde(entry)[1]


def run(native, flags, stop=0, strings=b'', nested=False):
    def evaluate(cpu, mem):
        mem.put_bytes(s.ACT, native)
        mem.put_bytes(s.STR, strings)
        mem.put_bytes(vec, struct.pack('<3Q4B', 4096, output, 3, 0, 0, flags>>1 & 1, flags & 1))
        mem.put_bytes(output, b'XYZ')
        trace = []
        step = cpu.step

        def follow(row):
            if row.op == 'call':
                direct = entry <= row.va < end
                if direct and row.target == child:
                    assert cpu.regs[s.RSI] == s.ACT+16 and cpu.regs[s.RDX] == vec
                if (direct and not nested) or (nested and row.target in (ws,uint) and not direct):
                    target = row.target
                    arg = '-'
                    if target == ws:
                        arg = 's'+mem.bytes_at(cpu.regs[s.RSI],cpu.regs[s.RDX]).hex()
                    if target == uint:
                        arg = 'u'+str(cpu.regs[s.RDX])
                    trace.append((row.va,target,mem.read(vec+16,8),arg))
                    if len(trace) == stop:
                        if target == ws:
                            cpu.regs[m.RAX],cpu.regs[s.RDX] = 0xbad07,0xbad11
                        else:
                            mem.put_bytes(cpu.regs[s.RDI], error[8:] if target == uint else error)
                        return row.next
            return step(row)
        cpu.step = follow
        try:
            cpu.run(entry, {s.RDI:s.OUT,s.RSI:s.ACT,s.RDX:vec})
        finally:
            cpu.step = step
        return mem.bytes_at(output,mem.read(vec+16,8)),mem.bytes_at(s.OUT,24),trace
    return oracle.evaluate(evaluate)


def make_record(flags, action):
    native = bytearray(326)
    struct.pack_into('<IIQ',native,0,flags>>3 & 1,0xdeadbeef,delayed.NUMBERS[flags%10])
    native[16:16+len(action)] = action
    struct.pack_into('<QQ',native,256,delayed.NUMBERS[(flags+3)%10],delayed.NUMBERS[(flags+6)%10])
    native[272:292] = bytes(range(20))
    native[292:294] = bytes([flags>>2 & 1, flags>>4 & 1])
    native[294:] = bytes(range(41,73))
    return native


if __name__ == '__main__':
    print('target',delayed.TARGET)
    describe(entry)
    print('code',hex(entry),code(entry,end-entry).hex())
    sites = set()
    for flags in range(32):
        native = make_record(flags, (0x86).to_bytes(8,'little'))
        wire,status,trace = run(native,flags)
        assert status[:8] == (2**63+4).to_bytes(8,'little')
        print('wire',flags,wire.hex())
        for j,(va,target,n,arg) in enumerate(trace,1):
            prefix,result,calls = run(native,flags,j)
            assert calls == trace[:j] and prefix == wire[:n] and result == error,(hex(va),result.hex())
            sites.add(target)
            print('stop',hex(va),hex(target),n,arg,result.hex())
    for target in sorted(sites):
        describe(target)
