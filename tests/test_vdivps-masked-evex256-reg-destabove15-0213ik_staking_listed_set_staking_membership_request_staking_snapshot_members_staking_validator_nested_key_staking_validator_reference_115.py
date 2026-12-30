import math, struct, sys, unittest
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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out

def unpackf(v):
    return [struct.unpack("<f", struct.pack("<I", (v >> (32 * i)) & 0xFFFFFFFF))[0] for i in range(8)]

SRC1 = [8.0, 9.0, -12.0, 7.5, 10.0, -20.0, 6.0, 3.0]
SRC2 = [2.0, 3.0, 4.0, 2.5, 5.0, 4.0, 2.0, 1.5]
QUOT = [4.0, 3.0, -3.0, 3.0, 2.0, -5.0, 3.0, 2.0]
OLD = [100.0, 200.0, 300.0, 400.0, 500.0, 600.0, 700.0, 800.0]

def model(mask, z):
    return packf([QUOT[i] if mask >> i & 1 else (0.0 if z else OLD[i]) for i in range(8)])

class MaskedRegDestAbove15Vdivps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x64, 0x2A, 0x5E, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x64, 0xA7, 0x5E, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7C, 0x29, 0x5E, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x64, 0xAA, 0x5E, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1C, 0x22, 0x5E, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x04, 0x2B, 0x5E, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3C, 0xAD, 0x5E, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x04, 0x26, 0x5E, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vdivps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x64, 0x2A, 0x5E, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE3), (1, 0xE0), (1, 0xE2), (1, 0xE5), (2, 0xE4), (2, 0x60), (2, 0x65), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x5D), (4, 0x5F), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x33, 0xCC]:
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5E, 0xCC]))
                    self.assertEqual(m.zmm[17], model(mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0xAA, 0x5E, 0xCC]))
                    self.assertEqual(m.zmm[17], model(mask, 1), mask)
                m = machine(mod, k={2: 0xAA}, ymm={17: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x5E, 0xCC]))
                self.assertEqual(m.zmm[17], packf([SRC1[i] if not (0xAA >> i & 1) else QUOT[i] for i in range(8)]))
                m = machine(mod, k={2: 0x55}, ymm={17: packf(SRC2), 3: packf(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x64, 0x2A, 0x5E, 0xC9]))
                self.assertEqual(m.zmm[17], packf([QUOT[i] if 0x55 >> i & 1 else SRC2[i] for i in range(8)]))
                m = machine(mod, k={5: 0x99}, ymm={25: packf(OLD), 8: packf(SRC1), 9: packf(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3C, 0xAD, 0x5E, 0xC9]))
                self.assertEqual(m.zmm[25], model(0x99, 1))
                inf = float("inf"); nan = float("nan")
                m = machine(mod, k={2: 0xFF}, ymm={17: packf(OLD), 3: packf([1.0, -1.0, 0.0, inf, -inf, 1.0, nan, 5.0]), 4: packf([0.0, 0.0, 0.0, inf, 2.0, inf, 1.0, -0.0])})
                m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5E, 0xCC]))
                got = unpackf(m.zmm[17])
                self.assertEqual(got[0], inf); self.assertEqual(got[1], -inf)
                self.assertTrue(math.isnan(got[2])); self.assertTrue(math.isnan(got[3]))
                self.assertEqual(got[4], -inf); self.assertEqual(got[5], 0.0)
                self.assertTrue(math.isnan(got[6])); self.assertEqual(got[7], -inf)
if __name__ == "__main__": unittest.main()
