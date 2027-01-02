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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (32 * i)
    return out
def unpack_f(value): return list(struct.unpack("<16f", value.to_bytes(64, "little")))
def unpack_bits(value): return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
def fbits(v): return struct.unpack("<I", struct.pack("<f", v))[0]
SRC1 = [1.5, -2.25, 4.0, -0.125, -0.5, 1024.0, 3.0, -7.75, 0.25, -1.0, 16.5, -0.375, 2.0, -64.0, 0.0625, -9.5]
SRC2 = [-2.5, 1.75, -4.5, 0.5, 0.25, -512.0, -3.0, 7.75, -0.125, 1.0, -16.5, 0.375, -2.0, 32.0, -0.0625, 9.5]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0, 900.5, -1000.0, 1100.25, -1200.5, 1300.0, -1400.75, 1500.5, -1600.0]
def range_bits(a, b, imm):
    def is_nan(x): return x & 0x7F800000 == 0x7F800000 and x & 0x007FFFFF
    def is_snan(x): return is_nan(x) and not x & 0x00400000
    if is_snan(a): return a | 0x00400000
    if is_snan(b): return b | 0x00400000
    if is_nan(a) and is_nan(b): sel = a
    elif is_nan(a): sel = b
    elif is_nan(b): sel = a
    else:
        av = struct.unpack("<f", struct.pack("<I", a))[0]
        bv = struct.unpack("<f", struct.pack("<I", b))[0]
        op = imm & 3
        if op == 0: sel = a if (av < bv or (av == bv and a >> 31)) else b
        elif op == 1: sel = a if (av > bv or (av == bv and not a >> 31)) else b
        elif op == 2: sel = a if abs(av) < abs(bv) or (abs(av) == abs(bv) and a >> 31) else b
        else: sel = a if abs(av) > abs(bv) or (abs(av) == abs(bv) and not a >> 31) else b
    sign = [a >> 31, sel >> 31, 0, 1][imm >> 2 & 3]
    return (sel & 0x7FFFFFFF) | sign << 31
def model(src1, src2, old, mask, z, imm):
    return pack_bits([range_bits(fbits(src1[i]), fbits(src2[i]), imm) if mask >> i & 1 else (0 if z else fbits(old[i])) for i in range(16)])
ALL = (1 << 16) - 1
BASE = [98, 227, 85, 67, 80, 228, 11]
BASEZ = [98, 227, 85, 195, 80, 228, 11]
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 85, 67, 80, 228, 11],20,('x',4),2899), ([98, 227, 85, 195, 80, 228, 11],20,('x',4),2907), ([98, 227, 125, 65, 80, 192, 0],16,('x',0),1), ([98, 67, 5, 199, 80, 255, 31],31,('x',15),8191), ([98, 67, 109, 69, 80, 201, 165],25,('x',9),42277), ([98, 195, 13, 194, 80, 214, 6],18,('x',14),1770), ([98, 227, 69, 70, 80, 207, 255],17,('x',7),65398), ([98, 67, 125, 65, 80, 240, 4],30,('x',8),1025), ([98, 195, 29, 196, 80, 221, 9],19,('x',13),2508), ([98, 99, 93, 66, 80, 229, 15],28,('x',5),3906), ([98, 195, 37, 71, 80, 251, 0],23,('x',11),183), ([98, 99, 117, 195, 80, 218, 90],27,('x',2),23067)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrangeps", ("x", a), b, 4, cc, 7))
                bad = []
                for idx, val in [(1,0xA3),(1,0xF3),(1,0xE2),(1,0xE1),(1,0xE0),(2,0xD5),(2,0x54),(2,0x56),(2,0x57),(2,0x51),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4B),(3,0x40),(4,0x4F),(4,0x51),(4,0x00),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in list(range(16)) + [0xF0, 0xA5, 0x5A, 0xFF]:
                    raw = list(BASE); raw[6] = imm
                    rawz = list(BASEZ); rawz[6] = imm
                    for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001]:
                        m = machine(mod, k={3: mask}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[20], model(SRC1, SRC2, OLD, mask, 0, imm) & ((1 << 128) - 1))
                    m = machine(mod, k={3: 0xAAAA}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
                    m.step(dec(mod, rawz)); self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, 0xAAAA, 1, imm), hex(imm))
                m = machine(mod, k={7: ALL}, zmm={31: pack_f(OLD), 15: pack_f(SRC2)})
                m.zmm[31] = pack_f(SRC1); m.xmm[31] = pack_f(SRC1) & ((1 << 128) - 1)
                m.step(dec(mod, [98, 67, 5, 199, 80, 255, 31])); self.assertEqual(m.zmm[31], model(SRC1, SRC2, SRC1, ALL, 1, 0x1F))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_f(SRC1), 0: pack_f(SRC2)})
                m.step(dec(mod, [98, 227, 125, 65, 80, 192, 0])); self.assertEqual(m.zmm[16], model(SRC1, SRC2, SRC1, 0x5555, 0, 0))
    def test_anchors(self):
        for mod in MODULES:
            raw = list(BASE); raw[6] = 0x04
            m = machine(mod, k={3: ALL}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, raw))
            self.assertEqual(unpack_f(m.zmm[20]), [-2.5, -2.25, -4.5, -0.125, -0.5, -512.0, -3.0, -7.75, -0.125, -1.0, -16.5, -0.375, -2.0, -64.0, -0.0625, -9.5])
            raw[6] = 0x09
            m = machine(mod, k={3: ALL}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, raw))
            self.assertEqual(unpack_f(m.zmm[20]), [1.5, 1.75, 4.0, 0.5, 0.25, 1024.0, 3.0, 7.75, 0.25, 1.0, 16.5, 0.375, 2.0, 32.0, 0.0625, 9.5])
            raw[6] = 0x0F
            m = machine(mod, k={3: ALL}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, raw))
            self.assertEqual(unpack_f(m.zmm[20]), [-2.5, -2.25, -4.5, -0.5, -0.5, -1024.0, -3.0, -7.75, -0.25, -1.0, -16.5, -0.375, -2.0, -64.0, -0.0625, -9.5])
            m = machine(mod, k={3: 0}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], pack_f(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack_f(OLD), 21: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[20], 0)
    def test_specials(self):
        cases = [
            (0x00000000, 0x80000000, 0x04, 0x80000000),
            (0x00000000, 0x80000000, 0x05, 0x00000000),
            (0x00000000, 0x80000000, 0x06, 0x80000000),
            (0x00000000, 0x80000000, 0x07, 0x00000000),
            (0x40000000, 0xC0000000, 0x06, 0xC0000000),
            (0x40000000, 0xC0000000, 0x07, 0x40000000),
            (0x7F800000, 0x3F800000, 0x04, 0x3F800000),
            (0xFF800000, 0xBF800000, 0x05, 0xBF800000),
            (0x00000001, 0x80000002, 0x06, 0x00000001),
            (0x00000001, 0x80000002, 0x07, 0x80000002),
            (0x7FC00001, 0x40000000, 0x04, 0x40000000),
            (0x40000000, 0xFFC00002, 0x0D, 0xC0000000),
            (0x7FC00001, 0xFFC00002, 0x08, 0x7FC00001),
            (0x7FC00001, 0xFFC00002, 0x0C, 0xFFC00001),
            (0x7F800001, 0x40000000, 0x0C, 0x7FC00001),
            (0x40000000, 0xFF800003, 0x08, 0xFFC00003),
            (0x7F800001, 0xFFC00002, 0x04, 0x7FC00001),
            (0xFFC00002, 0x7F800001, 0x04, 0x7FC00001),
        ]
        for mod in MODULES:
            for a, b, imm, expected in cases:
                raw = list(BASE); raw[6] = imm
                m = machine(mod, k={3: ALL}, zmm={20: pack_f(OLD), 21: pack_bits([a] * 16), 4: pack_bits([b] * 16)})
                m.step(dec(mod, raw))
                self.assertEqual(unpack_bits(m.zmm[20]), [expected] * 16, (hex(a), hex(b), hex(imm)))
if __name__ == "__main__": unittest.main()
