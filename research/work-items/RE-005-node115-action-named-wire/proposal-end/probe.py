"""Static proposal Time path with synthetic formatting sinks."""
from pathlib import Path
import sys

import capstone as cs

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proposal-vote-pair"))
import probe as pair

r, image = pair.r, pair.image
slots = [0x64e1158, 0x64e1160, 0x642c218, 0x64df4a0, 0x64df6f0, 0x64e0270]
date, clock, char, free, fmt, decimal = map(image.word, slots)
print("capstone", cs.__version__)
for slot in slots:
    print(hex(slot), hex(image.word(slot)))
assert image.read(0x459f78, 4) == b'Time'
pair.evidence([0x241d410, 0x226cf70, 0x227e5c0, date, clock, char, r.sa_WS])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {i.address:i for start, size in [(clock, 0x236), (date, 0x20f)] for i in md.disasm(image.code(start, size), start)
       if i.mnemonic in ('imul', 'ror')}
names = 'rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15'.split()


class End(pair.Pair):
    def step(self, va):
        if va == 0x1628d77:
            assert image.code(va, 2) == bytes.fromhex("d0eb")
            self.regs[3] = (self.regs[3] & ~255) | ((self.regs[3] & 255) >> 1)
            return va+2
        if va not in ops:
            return super().step(va)
        ins = ops[va]
        def index(op):
            name = ins.reg_name(op.reg)
            return names.index('r'+name[1:] if name.startswith('e') else name.rstrip('d'))
        dst, *args = ins.operands
        width = 8*dst.size
        mask = (1 << width)-1
        a = self.regs[index(dst)] & mask
        if ins.mnemonic == 'ror':
            shift = args[0].imm
            result = (a >> shift) | (a << (width-shift))
        else:
            b = self.regs[index(args[0])]
            result = b * (args[1].imm if len(args)==2 else a)
        self.regs[index(dst)] = result & mask
        return va+ins.size


def run(mode, packed, seconds, nanos, fault=0, mutation=None):
    m = End(image, mutation or {})
    buf, out = pair.setup(m, mode, 0, fault)
    st = m.add_region(r.sa_ST_AT, 128)
    temp = m.add_region(r.STR_AT, 64)
    for off in (8, 32, 56):
        r.put(st, off, 8, r.STR_AT)
    r.put(st, 48, 8, 2**63)
    r.put(st, 88, 4, packed)
    r.put(st, 92, 4, seconds)
    r.put(st, 96, 4, nanos)
    st[100:120] = bytes(range(20))

    def write(ptr, data):
        n = m.load(ptr+16, 8)
        assert n+len(data) <= 64
        temp[n:n+len(data)] = data
        m.store(ptr, 8, 64)
        m.store(ptr+8, 8, r.STR_AT)
        m.store(ptr+16, 8, n+len(data))
        m.regs[0] = 0

    def fraction(machine):
        spec = image.read(m.regs[2], 10)
        assert spec[:7] == bytes.fromhex('012ec320000069')
        assert m.load(m.regs[1]+8, 8) == decimal
        value = m.load(m.load(m.regs[1], 8), 4)
        write(m.regs[7], f'.{value:0{spec[7]}d}'.encode())

    m.stubs[char] = lambda machine: write(m.regs[7], bytes([m.regs[6]]))
    m.stubs[fmt] = fraction
    m.stubs[free] = lambda machine: None
    m.regs[6], m.regs[2] = r.sa_ST_AT, r.SER_AT
    m.run(0x241d410)
    return pair.result(m, buf, out)


print("table", image.read(0x46bfcb, 733).hex())
print("formats", image.read(0x46c7a4, 30).hex())
for year, flags, days in [(2023, 8, 365), (2024, 1, 366)]:
    for ordinal in range(1, days+1):
        packed = year*8192 + ordinal*16 + flags
        wire, _, _ = run(0, packed, 0, 0)
        assert wire[3] == 0xb3
        print("day", packed, wire[4:14].decode())
for mode in (0, 1):
    for packed in [16, 9999*8192+365*16+8, 2024*8192+60*16+1]:
        for seconds, nanos in [(0,0), (59,1), (60,1000), (3599,1000000),
                               (3600,999999000), (45296,120000000),
                               (86399,999999999), (86399,1000000000),
                               (86399,1001000000), (86399,1999999999)]:
            case = mode, packed, seconds, nanos
            wire, _, trace = run(*case)
            print("wire", *case, wire.hex())
            partial, error, calls = run(*case, fault=3)
            assert calls == trace[:3] and trace[2][0] == r.sa_WS
            assert partial == wire[:trace[2][1]-3]
            print("fault", *case, partial.hex(), error.hex())
for site in [0x227e632, 0x162a820, 0x1628d59]:
    assert run(*case, mutation={site:0x21}) != run(*case)
    print("detected", hex(site))
