import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC1 = [2143289345, 2139095041, 0, 1065353216, 4286578688, 2139095040, 3221225472, 1073741824, 2147483648, 3212836864, 1, 2147483649, 4290847557, 4286653253, 1056964608, 3266576384]
TABLE = [1985229328, 2271560481, 2557891634, 2844222787, 3130553940, 3416885093, 3703216246, 3989547399, 4275878552, 267242409, 285138106, 554692043, 839974620, 1126240237, 1412567294, 1698898191]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
CONSTS = [None, None, None, 0xFFC00000, 0xFF800000, 0x7F800000, None, 0x80000000, 0, 0xBF800000, 0x3F800000, 0x3F000000, 0x42B40000, 0x3FC90FDB, 0x7F7FFFFF, 0xFF7FFFFF]
def classify(s):
    exp, mant = (s >> 23) & 0xFF, s & 0x7FFFFF
    if exp == 0xFF and mant and mant >> 22: return 0
    if exp == 0xFF and mant: return 1
    if exp == 0 and mant == 0: return 2
    if s == 0x3F800000: return 3
    if s == 0xFF800000: return 4
    if s == 0x7F800000: return 5
    return 6 if s >> 31 else 7
def model(s1, tbl, old, mask, z):
    out = []
    for lane in range(16):
        s, o = s1[lane], old[lane]
        if not (mask >> lane & 1):
            out.append(0 if z else o); continue
        resp = (tbl[lane] >> (4 * classify(s))) & 0xF
        if resp == 0: out.append(o)
        elif resp == 1: out.append(s)
        elif resp == 2: out.append(s | 0x7FC00000)
        elif resp == 6: out.append(0xFF800000 if s >> 31 else 0x7F800000)
        else: out.append(CONSTS[resp])
    return pack(out)
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 117, 67, 84, 228, 90], 20, ("x", 4), 46099), ([98, 227, 117, 195, 84, 228, 90], 20, ("x", 4), 46107), ([98, 67, 5, 199, 84, 255, 255], 31, ("x", 15), 130815), ([98, 227, 125, 65, 84, 192, 0], 16, ("x", 0), 1), ([98, 67, 85, 69, 84, 201, 165], 25, ("x", 9), 84565), ([98, 195, 13, 194, 84, 214, 18], 18, ("x", 14), 9450), ([98, 227, 101, 70, 84, 255, 52], 23, ("x", 7), 26678), ([98, 67, 45, 68, 84, 228, 120], 28, ("x", 12), 61604), ([98, 227, 109, 65, 84, 201, 155], 17, ("x", 1), 79393), ([98, 67, 61, 199, 84, 240, 205], 30, ("x", 8), 105103), ([98, 195, 21, 67, 84, 247, 239], 22, ("x", 15), 122579), ([98, 99, 93, 197, 84, 218, 60], 27, ("x", 2), 30797)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfixupimmps", ("x", a), b, 16, cc, 7))
                base = [98, 227, 117, 67, 84, 228, 90]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 225), (1, 226), (1, 224), (1, 235), (1, 231), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 64), (3, 83), (3, 3), (3, 35), (3, 99), (3, 75), (3, 192), (4, 83), (4, 85), (4, 80), (5, 100), (5, 36), (5, 164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(TABLE)})
                    m.step(dec(mod, [98, 227, 117, 67, 84, 228, 90]))
                    self.assertEqual(m.zmm[20], model(SRC1, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC1, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(TABLE)})
                    m.step(dec(mod, [98, 227, 117, 195, 84, 228, 90]))
                    self.assertEqual(m.zmm[20], model(SRC1, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={31: pack(OLD), 15: pack(TABLE)})
                m.step(dec(mod, [98, 67, 5, 199, 84, 255, 255]))
                self.assertEqual(m.zmm[31], model(OLD, TABLE, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(TABLE)})
                m.step(dec(mod, [98, 227, 125, 65, 84, 192, 0]))
                self.assertEqual(m.zmm[16], model(OLD, TABLE, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack(OLD), 21: pack(SRC1), 9: pack(TABLE)})
                m.step(dec(mod, [98, 67, 85, 69, 84, 201, 165]))
                self.assertEqual(m.zmm[25], model(SRC1, TABLE, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: 65535}, zmm={18: pack(OLD), 30: pack(SRC1), 14: pack(TABLE)})
                m.step(dec(mod, [98, 195, 13, 194, 84, 214, 18]))
                self.assertEqual(m.zmm[18], model(SRC1, TABLE, OLD, 65535, 1))
                m = machine(mod, k={3: 65535}, zmm={17: pack(SRC1), 4: pack(TABLE)})
                m.step(dec(mod, [98, 227, 117, 67, 84, 204, 90]))
                self.assertEqual(m.zmm[17], model(SRC1, TABLE, SRC1, 65535, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={17: pack(SRC1), 4: pack(TABLE)})
                m.step(dec(mod, [98, 227, 117, 67, 84, 204, 90]))
                self.assertEqual(m.zmm[17], model(SRC1, TABLE, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            for resp in range(16):
                tbl = [resp * 0x11111111] * 16
                m = machine(mod, k={3: 65535}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(tbl)})
                m.step(dec(mod, [98, 227, 117, 67, 84, 228, 90]))
                self.assertEqual(m.zmm[20], model(SRC1, tbl, OLD, 65535, 0), resp)
            m = machine(mod, k={3: 65535}, zmm={20: pack(OLD), 17: pack(SRC1), 4: 0})
            m.step(dec(mod, [98, 227, 117, 195, 84, 228, 90])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(TABLE)})
            m.step(dec(mod, [98, 227, 117, 67, 84, 228, 90])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(TABLE)})
            m.step(dec(mod, [98, 227, 117, 195, 84, 228, 90])); self.assertEqual(m.zmm[20], 0)
            tbl = [0] * 16; tbl[2] = 5 << 8; tbl[1] = 2 << 4
            m = machine(mod, k={3: 65535}, zmm={20: pack(OLD), 17: pack(SRC1), 4: pack(tbl)})
            m.step(dec(mod, [98, 227, 117, 67, 84, 228, 90]))
            self.assertEqual((m.zmm[20] >> 64) & 0xFFFFFFFF, 0x7F800000)
            self.assertEqual((m.zmm[20] >> 32) & 0xFFFFFFFF, 0x7FC00001)
if __name__ == "__main__": unittest.main()
