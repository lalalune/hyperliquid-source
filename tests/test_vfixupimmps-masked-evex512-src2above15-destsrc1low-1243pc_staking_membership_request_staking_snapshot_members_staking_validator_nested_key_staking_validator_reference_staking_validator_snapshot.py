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
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 179, 101, 74, 84, 209, 10], 2, ("x", 17), 5170), ([98, 179, 101, 202, 84, 209, 10], 2, ("x", 17), 5178), ([98, 19, 125, 207, 84, 255, 255], 15, ("x", 31), 130575), ([98, 179, 5, 73, 84, 192, 0], 0, ("x", 16), 241), ([98, 51, 85, 75, 84, 204, 90], 9, ("x", 20), 46163), ([98, 19, 13, 205, 84, 197, 165], 8, ("x", 29), 84717), ([98, 179, 117, 78, 84, 251, 18], 7, ("x", 19), 9238), ([98, 179, 45, 76, 84, 221, 52], 3, ("x", 21), 26788), ([98, 51, 77, 74, 84, 230, 120], 12, ("x", 22), 61538), ([98, 179, 109, 73, 84, 201, 155], 1, ("x", 17), 79393), ([98, 147, 61, 73, 84, 232, 205], 5, ("x", 24), 105089), ([98, 51, 69, 79, 84, 208, 239], 10, ("x", 16), 122487)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfixupimmps", ("x", a), b, 16, cc, 7))
                base = [98, 179, 101, 74, 84, 209, 10]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 177), (1, 178), (1, 176), (1, 183), (2, 229), (2, 100), (2, 102), (2, 103), (2, 97), (3, 72), (3, 90), (3, 66), (3, 10), (3, 42), (3, 106), (4, 83), (4, 0), (4, 255), (5, 81), (5, 145), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
                    m.step(dec(mod, [98, 179, 101, 74, 84, 209, 10]))
                    self.assertEqual(m.zmm[2], model(SRC1, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
                    m.step(dec(mod, [98, 179, 101, 202, 84, 209, 10]))
                    self.assertEqual(m.zmm[2], model(SRC1, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(TABLE)})
                m.step(dec(mod, [98, 19, 125, 207, 84, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, TABLE, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(TABLE)})
                m.step(dec(mod, [98, 179, 5, 73, 84, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC1, TABLE, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(TABLE)})
                m.step(dec(mod, [98, 51, 85, 75, 84, 204, 90]))
                self.assertEqual(m.zmm[9], model(SRC1, TABLE, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(TABLE)})
                m.step(dec(mod, [98, 19, 13, 205, 84, 197, 165]))
                self.assertEqual(m.zmm[8], model(SRC1, TABLE, OLD, 65535, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: 65535}, zmm={3: pack(SRC1), 17: pack(TABLE)})
                m.step(dec(mod, [98, 179, 101, 74, 84, 217, 10]))
                self.assertEqual(m.zmm[3], model(SRC1, TABLE, SRC1, 65535, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack(SRC1), 17: pack(TABLE)})
                m.step(dec(mod, [98, 179, 101, 74, 84, 217, 10]))
                self.assertEqual(m.zmm[3], model(SRC1, TABLE, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            for resp in range(16):
                tbl = [resp * 0x11111111] * 16
                m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
                m.step(dec(mod, [98, 179, 101, 74, 84, 209, 10]))
                self.assertEqual(m.zmm[2], model(SRC1, tbl, OLD, 65535, 0), resp)
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 3: pack(SRC1), 17: 0})
            m.step(dec(mod, [98, 179, 101, 202, 84, 209, 10])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
            m.step(dec(mod, [98, 179, 101, 74, 84, 209, 10])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
            m.step(dec(mod, [98, 179, 101, 202, 84, 209, 10])); self.assertEqual(m.zmm[2], 0)
            tbl = [0] * 16; tbl[2] = 5 << 8; tbl[1] = 2 << 4
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
            m.step(dec(mod, [98, 179, 101, 74, 84, 209, 10]))
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, 0x7F800000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 0x7FC00001)
if __name__ == "__main__": unittest.main()
