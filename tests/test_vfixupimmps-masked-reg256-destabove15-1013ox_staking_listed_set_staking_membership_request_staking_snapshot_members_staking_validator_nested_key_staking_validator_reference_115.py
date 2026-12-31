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

def fixup_lane(a, tbl, old):
    exp = (a >> 23) & 0xFF; frac = a & 0x7FFFFF
    if exp == 0xFF and frac: j = 0 if frac & 0x400000 else 1
    elif exp == 0xFF: j = 4 if a >> 31 else 5
    elif exp == 0 and not frac: j = 2
    elif a == 0x3F800000: j = 3
    elif a >> 31: j = 6
    else: j = 7
    resp = (tbl >> (4 * j)) & 15
    return {0: old, 1: a, 2: a | 0x7FC00000, 3: 0xFFC00000,
            4: 0xFF800000, 5: 0x7F800000,
            6: (a & 0x80000000) | 0x7F800000, 7: 0x80000000,
            8: 0, 9: 0xBF800000, 10: 0x3F800000, 11: 0x3F000000,
            12: 0x42B40000, 13: 0x3FC90FDB, 14: 0x7F7FFFFF,
            15: 0xFF7FFFFF}[resp]

# one lane per token: QNaN, SNaN, -0, +1, -inf, +inf, neg, pos
SRC1 = [0x7FC00001, 0x7F800001, 0x80000000, 0x3F800000,
        0xFF800000, 0x7F800000, fbits(-2.5), fbits(2.5)]
# table nibbles j=0..7 -> responses 3,2,10,1,8,9,11,12
TBL = [0xCB981A23] * 8
OLD = [0xA0A0A0A0 + i for i in range(8)]
def model(s1, tbl, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(fixup_lane(s1[i], tbl[i], old[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vfixupimmps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05], 17, ("x", 4), 3 | 2 << 5 | 5 << 9, 7), ([0x62, 0x23, 0x65, 0xA7, 0x54, 0xFC, 0xFF], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0xFF << 9, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x54, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xE3, 0x65, 0xAA, 0x54, 0xCC, 0x85], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 0x85 << 9, 7), ([0x62, 0x83, 0x1D, 0x22, 0x54, 0xCF, 0x12], 17, ("x", 31), 28 | 2 << 5 | 0x12 << 9, 7), ([0x62, 0x23, 0x05, 0x2B, 0x54, 0xC0, 0x34], 24, ("x", 16), 15 | 3 << 5 | 0x34 << 9, 7), ([0x62, 0x43, 0x3D, 0xAD, 0x54, 0xC9, 0x56], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0x56 << 9, 7), ([0x62, 0xA3, 0x05, 0x26, 0x54, 0xE1, 0x78], 20, ("x", 17), 31 | 6 << 5 | 0x78 << 9, 7), ([0x62, 0xA3, 0x7D, 0x22, 0x54, 0xCA, 0x3A], 17, ("x", 18), 16 | 2 << 5 | 0x3A << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vfixupimmps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE7), (1, 0xEB), (1, 0xE0), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x53), (4, 0x55), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x0F, 0xF0, 0x81, 0x3C]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(TBL)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]))
                    self.assertEqual(m.zmm[17], model(SRC1, TBL, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, TBL, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(TBL)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0xAA, 0x54, 0xCC, 0x85]))
                    self.assertEqual(m.zmm[17], model(SRC1, TBL, OLD, mask, 1), hex(mask))
                # full mask: indefinite QNaN, quieted SNaN,
                # +1 for zero, +1 pass, +0 for -inf, -1 for
                # +inf, 0.5 for negative, 90.0 for positive
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(TBL)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], packd([0xFFC00000, 0x7FC00001, 0x3F800000, 0x3F800000, 0, 0xBF800000, 0x3F000000, 0x42B40000]))
                # every response 0..15 via positive-finite
                # token 7 (nibble 7 of each table lane)
                s1 = [fbits(2.5)] * 8
                tbl = [(r << 28) for r in range(8)]
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(s1), 4: packd(tbl)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], model(s1, tbl, OLD, 0xFF, 0))
                tbl = [((r + 8) << 28) for r in range(8)]
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(s1), 4: packd(tbl)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], packd([0x80000000, 0, 0xBF800000, 0x3F800000, 0x3F000000, 0x42B40000, 0x3FC90FDB, 0x7F7FFFFF][:0] + [fixup_lane(s1[i], tbl[i], OLD[i]) for i in range(8)]))
                # denormals and -1 classify as finite sign
                s1 = [1, 0x80000001, 0xBF800000, 0x3F800001, 0, 0xFFC12345, 0xFF800001, fbits(-0.5)]
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(s1), 4: packd(TBL)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], model(s1, TBL, OLD, 0xFF, 0))
                # dest aliases src1 (vvvv=17) and table (rm=17)
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC1), 4: packd(TBL)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x22, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, TBL, SRC1, 0xAA, 0))
                m = machine(mod, k={2: 0x55}, ymm={17: packd(TBL), 3: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x2A, 0x54, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, TBL, TBL, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 8: packd(SRC1), 9: packd(TBL)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0xAD, 0x54, 0xC9, 0x56]))
                self.assertEqual(m.zmm[25], model(SRC1, TBL, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
