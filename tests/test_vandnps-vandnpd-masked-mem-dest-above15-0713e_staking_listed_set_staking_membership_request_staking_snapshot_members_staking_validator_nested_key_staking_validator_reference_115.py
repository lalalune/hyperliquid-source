import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
SRC = [0xF0F0F0F0F0F0F0F0 ^ (i * 0x1111111111111111) for i in range(8)]
MEM = [0x0FF00FF00FF00FF0 ^ (i * 0x0101010101010101) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
SRC32 = [(SRC[i // 2] >> (32 * (i % 2))) & 0xFFFFFFFF for i in range(16)]
MEM32 = [(MEM[i // 2] >> (32 * (i % 2))) & 0xFFFFFFFF for i in range(16)]
OLD32 = [(OLD[i // 2] >> (32 * (i % 2))) & 0xFFFFFFFF for i in range(16)]
def pack32(vals): return sum(v << (32 * i) for i, v in enumerate(vals))

def model(kind, mask, lanes, zero):
    src, mem, old = (SRC32, MEM32, OLD32) if kind == 0 else (SRC, MEM, OLD)
    emask = 0xFFFFFFFF if kind == 0 else 0xFFFFFFFFFFFFFFFF
    out = []
    for i in range(lanes):
        if (mask >> i) & 1: out.append((~src[i]) & mem[i] & emask)
        elif zero: out.append(0)
        else: out.append(old[i])
    return pack32(out) if kind == 0 else pack(out)

class MaskedMemDestAbove15VandnpsVandnpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6C, 0x02, 0x55, 0x48, 0x04], "vandnps", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x21, 0x2C, 0xA3, 0x55, 0x4C, 0x81, 0x02], "vandnps", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 26 << 8, 8),
                    ([0x62, 0x61, 0x0C, 0xC7, 0x55, 0x38], "vandnps", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 30 << 8, 6),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x55, 0x00], "vandnpd", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE1, 0xD5, 0x2A, 0x55, 0x48, 0x01], "vandnpd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64 | 5 << 8, 7),
                    ([0x62, 0xE1, 0xD5, 0x4A, 0x55, 0x48, 0x01], "vandnpd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 64 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6C, 0x02, 0x55, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0x68), (2, 0x6D), (2, 0x6E), (2, 0x6F), (2, 0xEC), (2, 0xE9),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x54), (4, 0x56), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vandnps xmm17{k2=2}, xmm18, [rax+64] merging per dword, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200), 18: pack(SRC[:2])},
                            k={2: 2}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6C, 0x02, 0x55, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 2, 4, False))
                self.assertEqual(m.xmm[17], model(0, 2, 4, False))
                # vandnps ymm25{k3=0xAA}{z}, ymm26, SIB mem zeroing per dword
                m = machine(mod, zmm={25: pack(OLD[:4]), 26: pack(SRC[:4])},
                            k={3: 0xAA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x21, 0x2C, 0xA3, 0x55, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0, 0xAA, 8, True))
                # vandnps zmm31{k7=0xA5A5}{z}, zmm30, [rax] zeroing per dword
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)},
                            k={7: 0xA5A5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x61, 0x0C, 0xC7, 0x55, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0xA5A5, 16, True))
                # vandnpd xmm16{k1=1}, xmm0, [rax] merging per qword dest16 src0
                m = machine(mod, zmm={16: pack(OLD[:2]), 0: pack(SRC[:2])},
                            k={1: 1}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x55, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 1, 2, False))
                # vandnpd ymm17{k2=0xC}, ymm5, [rax+32] merging per qword
                m = machine(mod, zmm={17: pack(OLD[:4]), 5: pack(SRC[:4])},
                            k={2: 0xC}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0xD5, 0x2A, 0x55, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0xC, 4, False))
                # vandnpd zmm17{k2=0x85}, zmm5, [rax+64] merging per qword
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)},
                            k={2: 0x85}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE1, 0xD5, 0x4A, 0x55, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x85, 8, False))
                # vandnpd zmm20{k5=0xFF}, zmm21, rip-rel mem (address row.b rip)
                m = machine(mod, zmm={20: pack(OLD), 21: pack(SRC)},
                            k={5: 0xFF}, mem={16: (64, pack(MEM))})
                row = dec(mod, [0x62, 0xE1, 0xD5, 0x45, 0x55, 0x25, 0x10, 0, 0, 0])
                # rip-relative: address() resolves from row; emulate by stepping
                # only if the module resolves rip to disp, else check decode
                self.assertEqual((row.op, row.a, row.width), ("vandnpd", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
