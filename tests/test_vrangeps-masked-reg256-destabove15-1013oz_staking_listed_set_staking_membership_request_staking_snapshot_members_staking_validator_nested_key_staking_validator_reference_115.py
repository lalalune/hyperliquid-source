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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def fval(b): return struct.unpack("<f", struct.pack("<I", b))[0]

def range_lane(a, b, imm):
    cmp_op, sign_ctl = imm & 3, imm >> 2 & 3
    a_nan = (a & 0x7FFFFFFF) > 0x7F800000
    b_nan = (b & 0x7FFFFFFF) > 0x7F800000
    if a_nan and not a & 0x400000: return a | 0x400000
    if b_nan and not b & 0x400000: return b | 0x400000
    if b_nan: tmp = a
    elif a_nan: tmp = b
    elif not a & 0x7FFFFFFF and not b & 0x7FFFFFFF and (a ^ b) & 0x80000000:
        tmp = 0x80000000 if not cmp_op & 1 else 0
    elif cmp_op >= 2 and a & 0x7FFFFFFF == b & 0x7FFFFFFF and (a ^ b) & 0x80000000:
        tmp = a
    else:
        fa, fb = fval(a), fval(b)
        if cmp_op >= 2: fa, fb = abs(fa), abs(fb)
        tmp = (b if fa <= fb else a) if cmp_op & 1 else (a if fa <= fb else b)
    if sign_ctl == 0: return (a & 0x80000000) | (tmp & 0x7FFFFFFF)
    if sign_ctl == 1: return tmp
    if sign_ctl == 2: return tmp & 0x7FFFFFFF
    return 0x80000000 | (tmp & 0x7FFFFFFF)

SRC1 = [fbits(x) for x in (1.5, -3.0, 2.5, -0.75, -4.0, 0.5, -1.25, 8.0)]
SRC2 = [fbits(x) for x in (2.0, -1.0, -2.5, 0.75, 3.0, -0.5, 1.25, -8.0)]
OLD = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3, 0xE4E4E4E4, 0xF5F5F5F5, 0x06060606, 0x17171717]
def model(s1, s2, old, mask, z, imm):
    return packd([range_lane(s1[i], s2[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])

BASE = [0x62, 0xE3, 0x65, 0x2A, 0x50, 0xCC, 0x05]
class MaskedReg256DestAbove15Vrangeps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ (BASE, 17, ("x", 4), 3 | 2 << 5 | 5 << 9, 7), ([0x62, 0x23, 0x65, 0xA7, 0x50, 0xFC, 0x0F], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 15 << 9, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x50, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xE3, 0x65, 0xAA, 0x50, 0xCC, 0x05], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 5 << 9, 7), ([0x62, 0x83, 0x1D, 0x22, 0x50, 0xCF, 0x09], 17, ("x", 31), 28 | 2 << 5 | 9 << 9, 7), ([0x62, 0x23, 0x05, 0x2B, 0x50, 0xC0, 0x06], 24, ("x", 16), 15 | 3 << 5 | 6 << 9, 7), ([0x62, 0x43, 0x3D, 0xAD, 0x50, 0xC9, 0x0C], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 12 << 9, 7), ([0x62, 0xA3, 0x05, 0x26, 0x50, 0xE1, 0x03], 20, ("x", 17), 31 | 6 << 5 | 3 << 9, 7), ([0x62, 0xA3, 0x7D, 0x22, 0x50, 0xCA, 0x0A], 17, ("x", 18), 16 | 2 << 5 | 10 << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrangeps", ("x", a), b, 32, cc, size))
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xE7), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x4F), (4, 0x51), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(BASE); b[idx] = val; bad.append(b)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(16):
                    raw = list(BASE); raw[6] = imm
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x3C]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        rawz = list(raw); rawz[3] |= 0x80
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1, imm), (imm, hex(mask)))
                # imm=5: MAX, sign of compare-selected operand
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, BASE))
                self.assertEqual([fval((m.zmm[17] >> (32*i)) & 0xFFFFFFFF) for i in range(8)],
                                 [2.0, -1.0, 2.5, 0.75, 3.0, 0.5, 1.25, 8.0])
                s1 = [0x7F800001, fbits(1.0), 0xFFC00000, fbits(2.0), 0, 0x80000000, fbits(-2.0), fbits(float("inf"))]
                s2 = [fbits(1.0), 0xFF800001, fbits(3.0), 0x7FC00000, 0x80000000, 0, fbits(2.0), fbits(float("-inf"))]
                for imm in [0, 1, 2, 3, 5, 10, 15]:
                    raw = list(BASE); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(s1), 4: packd(s2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(s1, s2, OLD, 0xFF, 0, imm), imm)
                # SNaN quieted, sign control inert even imm=15
                raw = list(BASE); raw[6] = 15
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(s1), 4: packd(s2)})
                m.step(dec(mod, raw))
                self.assertEqual((m.zmm[17] >> 0) & 0xFFFFFFFF, 0x7FC00001)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0xFFC00001)
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x22, 0x50, 0xCC, 0x01]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0, 1))
                m = machine(mod, k={2: 0x55}, ymm={17: packd(SRC2), 3: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x2A, 0x50, 0xC9, 0x02]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0, 2))
                m = machine(mod, k={5: 0x99}, ymm={25: packd(OLD), 8: packd(SRC1), 9: packd(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0xAD, 0x50, 0xC9, 0x0E]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x99, 1, 14))
if __name__ == "__main__": unittest.main()
