import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

SW = [0x8000, 0x7FFF, 0xFFFF, 0, 1, 0xFFFE, 0x4000, 0xC000, 0x1234, 0x9ABC, 0x0100, 0xFF00, 3, 0xFFFD, 0x7FFE, 0x8001, 0x5555, 0xAAAA, 0x2000, 0xE000, 0x00FF, 0xFF01, 100, 0xFF9C, 0x6000, 0xA000, 0x0800, 0xF800, 7, 0xFFF9, 0x3FFF, 0xC001]
MW = [0x7FFF, 0x8000, 1, 0xFFFF, 0xFFFE, 1, 0xC000, 0x4000, 0x9ABC, 0x1234, 0xFF00, 0x0100, 0xFFFD, 3, 0x8001, 0x7FFE, 0xAAAA, 0x5555, 0xE000, 0x2000, 0xFF01, 0x00FF, 0xFF9C, 100, 0xA000, 0x6000, 0xF800, 0x0800, 0xFFF9, 7, 0xC001, 0x3FFF]
OW = [0xA500 + i for i in range(32)]
SQ = [0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0, 1, 0xFFFFFFFFFFFFFFFE, 0x4000000000000000, 0xC000000000000000]
MQ = [0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 1, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 1, 0xC000000000000000, 0x4000000000000000]
OQ = [0xA500000000000000 + i for i in range(8)]
def packw(w): return sum(x << (16 * i) for i, x in enumerate(w))
def packq(w): return sum(x << (64 * i) for i, x in enumerate(w))

def model(kind, mask, width, zero):
    s16 = lambda x: x - 0x10000 if x & 0x8000 else x
    s64 = lambda x: x - 0x10000000000000000 if x & 0x8000000000000000 else x
    out = 0
    if kind == 0:
        for i in range(width // 2):
            v = ((((s16(SW[i]) * s16(MW[i])) >> 14) + 1) >> 1 & 0xFFFF) if mask >> i & 1 else (0 if zero else OW[i])
            out |= v << (16 * i)
    else:
        for i in range(width // 8):
            if mask >> i & 1:
                v = (max(s64(SQ[i]), s64(MQ[i])) if kind == 1 else min(s64(SQ[i]), s64(MQ[i]))) & 0xFFFFFFFFFFFFFFFF
            else:
                v = 0 if zero else OQ[i]
            out |= v << (64 * i)
    return out

class MaskedMemDestAbove15VpmulhrswVpmaxsqVpminsq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x0B, 0x48, 0x04], "vpmulhrsw", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x3D, 0x4C, 0x81, 0x02], "vpmaxsq", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0xC7, 0x39, 0x38], "vpminsq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x0B, 0x00], "vpmulhrsw", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0xD5, 0x2A, 0x39, 0x48, 0x01], "vpminsq", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x0B, 0x48, 0x01], "vpmulhrsw", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x02, 0x0B, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0x6C), (2, 0x6E), (2, 0x6F), (2, 0x69), (2, 0xED),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x3D), (4, 0x39), (4, 0x3E), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: packw(OW[:8]) | (0xFF << 200), 18: packw(SW[:8])},
                            k={2: 0xA5}, mem={64: (16, packw(MW[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x0B, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0xA5, 16, False))
                m = machine(mod, zmm={25: packq(OQ[:4]), 26: packq(SQ[:4])},
                            k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (32, packq(MQ[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x3D, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5, 32, True))
                m = machine(mod, zmm={31: packq(OQ), 30: packq(SQ)},
                            k={7: 0xA5}, mem={0: (64, packq(MQ))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0xC7, 0x39, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                m = machine(mod, zmm={16: packw(OW[:8]), 0: packw(SW[:8])},
                            k={1: 0x3C}, mem={0: (16, packw(MW[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x0B, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x3C, 16, False))
                m = machine(mod, zmm={17: packq(OQ[:4]), 5: packq(SQ[:4])},
                            k={2: 0xA}, mem={32: (32, packq(MQ[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x39, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA, 32, False))
                m = machine(mod, zmm={17: packw(OW), 5: packw(SW)},
                            k={2: 0x8005A5A5}, mem={64: (64, packw(MW))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x0B, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x8005A5A5, 64, False))
                row = dec(mod, [0x62, 0xE2, 0xD5, 0x25, 0x3D, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width, row.cc), ("vpmaxsq", ("x", 20), 32, 5 | 16 | 64 | 21 << 8))
if __name__ == "__main__":
    unittest.main()
