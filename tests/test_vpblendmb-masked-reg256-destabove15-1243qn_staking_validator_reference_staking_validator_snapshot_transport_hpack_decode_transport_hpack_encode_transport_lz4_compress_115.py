import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

S1 = [0x00, 0x01, 0x7F, 0x80, 0xFF, 0x12, 0xAB, 0x0F, 0xF0, 0x55, 0xAA, 0x13, 0x24, 0x81, 0x40, 0xC0, 0x11, 0x22, 0x33, 0x44, 0x66, 0x77, 0x88, 0x99, 0xBE, 0xEF, 0xDE, 0xAD, 0x5A, 0xA5, 0x3C, 0xC3]
S2 = [0xFF, 0x80, 0x01, 0x7F, 0x00, 0x43, 0xDC, 0xF0, 0x0F, 0xAA, 0x55, 0x75, 0x86, 0x7E, 0x03, 0x0C, 0xEE, 0xDD, 0xCC, 0xBB, 0x99, 0x88, 0x77, 0x66, 0x41, 0x10, 0x21, 0x52, 0xA5, 0x5A, 0xC3, 0x3C]
OLD = [0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x06, 0x17, 0x28, 0x39, 0x4A, 0x5B, 0x6C, 0x7D, 0x8E, 0x9F] * 2
def model(s1, s2, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(s2[i])
        elif z: out.append(0)
        else: out.append(s1[i])
    return packb(out)

class MaskedReg256DestAbove15Vpblendmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x55, 0x2A, 0x66, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE2, 0x55, 0xAA, 0x66, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x22, 0x5D, 0xA7, 0x66, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x66, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x55, 0x2A, 0x66, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x22, 0x7D, 0x23, 0x66, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x42, 0x35, 0xAD, 0x66, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA2, 0x75, 0x26, 0x66, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA2, 0x75, 0x22, 0x66, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpblendmb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x55, 0x2A, 0x66, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x51), (2, 0x57), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0x00), (4, 0xFF), (4, 0x64), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x12345678, 0xF0F0F0F0, 0x0F0F0F0F, 0x1FFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x66, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0xAA, 0x66, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xA5A5A5A5}, ymm={17: packb(S1), 4: packb(S2)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x66, 0xCC]))
                self.assertEqual(m.zmm[17], model(S1, S2, 0xA5A5A5A5, 0))
                m = machine(mod, k={2: 0x5A5A5A5A}, ymm={17: packb(S2), 5: packb(S1)})
                m.step(dec(mod, [0x62, 0xA2, 0x55, 0xAA, 0x66, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S2, 0x5A5A5A5A, 1))
                m = machine(mod, k={5: 0xC3C3C3C3}, ymm={25: packb(OLD), 9: packb(S2)})
                m.step(dec(mod, [0x62, 0x42, 0x35, 0xAD, 0x66, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, 0xC3C3C3C3, 1))
if __name__ == "__main__": unittest.main()
