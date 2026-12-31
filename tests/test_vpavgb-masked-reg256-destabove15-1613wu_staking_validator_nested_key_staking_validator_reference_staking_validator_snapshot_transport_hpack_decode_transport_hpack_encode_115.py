import sys, unittest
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

S1 = [0, 1, 0xFF, 0x80, 2, 3, 0xFE, 0x12, 0xAB, 0x0F, 0xF0, 7, 8, 0x7F, 0x01, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x55, 0xAA, 0x99, 0x66, 0x00, 0xFF, 0x81, 0x7E, 0xC3, 0x3C, 0x5A, 0xA5]
S2 = [0, 0xFF, 2, 0x7F, 3, 2, 1, 0x43, 0xDC, 0xF0, 0x0F, 8, 7, 0x80, 0x00, 0xFF, 0xF0, 0xE0, 0xD0, 0xC0, 0xAA, 0x55, 0x66, 0x99, 0xFF, 0x00, 0x7E, 0x81, 0x3C, 0xC3, 0xA5, 0x5A]
OLD = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0x70, 0x81, 0x92, 0xA3, 0xB4, 0xC5, 0xD6, 0xE7, 0xF8, 0x09]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append((s1[lane] + s2[lane] + 1) >> 1)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packb(out)

class MaskedReg256DestAbove15Vpavgb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x55, 0x2A, 0xE0, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x55, 0xAA, 0xE0, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5D, 0xA7, 0xE0, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xE0, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x55, 0x2A, 0xE0, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7D, 0x23, 0xE0, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x41, 0x35, 0xAD, 0xE0, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA1, 0x75, 0x26, 0xE0, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA1, 0x75, 0x22, 0xE0, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpavgb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x55, 0x2A, 0xE0, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (2, 0xD5), (2, 0x54), (2, 0x51), (2, 0x56), (3, 0x0A), (3, 0x6A), (3, 0x32), (3, 0x28), (4, 0xE3), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0FF00FF0, 0x1FFFFFFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xE0, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0xAA, 0xE0, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0B0B0}, ymm={17: packb(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x75, 0x22, 0xE0, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0B0B0, 0))
                m = machine(mod, k={5: 0xC0C0C0C0}, ymm={25: packb(OLD), 9: packb(S2)})
                m.step(dec(mod, [0x62, 0x41, 0x35, 0xAD, 0xE0, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0C0C0, 1))
if __name__ == "__main__": unittest.main()
