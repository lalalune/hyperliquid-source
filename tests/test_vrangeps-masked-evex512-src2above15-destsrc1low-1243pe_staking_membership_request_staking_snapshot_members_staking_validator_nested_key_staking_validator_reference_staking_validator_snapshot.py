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
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
def unpack_bits(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
def fbits(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]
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
        if op == 0:
            sel = a if (av < bv or (av == bv and a >> 31)) else b
        elif op == 1:
            sel = a if (av > bv or (av == bv and not a >> 31)) else b
        elif op == 2:
            sel = a if abs(av) < abs(bv) or (abs(av) == abs(bv) and a >> 31) else b
        else:
            sel = a if abs(av) > abs(bv) or (abs(av) == abs(bv) and not a >> 31) else b
    sign = [a >> 31, sel >> 31, 0, 1][imm >> 2 & 3]
    return (sel & 0x7FFFFFFF) | sign << 31
def model(src1, src2, old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(range_bits(fbits(src1[lane]), fbits(src2[lane]), imm))
        elif z: out.append(0)
        else: out.append(fbits(old[lane]))
    return pack_bits(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 179, 101, 74, 80, 209, 5], 2, ("x", 17), 1330), ([98, 179, 101, 202, 80, 209, 15], 2, ("x", 17), 3898), ([98, 19, 125, 207, 80, 255, 255], 15, ("x", 31), 65295), ([98, 179, 5, 73, 80, 192, 0], 0, ("x", 16), 241), ([98, 51, 85, 75, 80, 204, 10], 9, ("x", 20), 2643), ([98, 19, 13, 205, 80, 197, 9], 8, ("x", 29), 2541), ([98, 179, 117, 78, 80, 251, 6], 7, ("x", 19), 1558), ([98, 179, 45, 76, 80, 221, 3], 3, ("x", 21), 932), ([98, 51, 77, 74, 80, 230, 12], 12, ("x", 22), 3170), ([98, 179, 109, 73, 80, 201, 1], 1, ("x", 17), 289), ([98, 147, 61, 73, 80, 232, 14], 5, ("x", 24), 3713), ([98, 51, 69, 79, 80, 208, 2], 10, ("x", 16), 631)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrangeps", ("x", a), b, 4, cc, 7))
                base = [98, 179, 101, 74, 80, 209, 5]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 180), (1, 178), (1, 176), (2, 229), (2, 100), (2, 102), (2, 103), (2, 97), (3, 72), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (4, 79), (4, 81), (4, 0), (5, 81), (5, 145), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in list(range(16)) + [0xF0, 0xA5, 0x5A, 0xFF]:
                    for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001]:
                        m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                        m.step(dec(mod, [98, 179, 101, 74, 80, 209, imm]))
                        self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                    m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98, 179, 101, 202, 80, 209, imm]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xAAAA, 1, imm), hex(imm))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 0: pack_f(SRC1), 31: pack_f(SRC2)})
                m.step(dec(mod, [98, 19, 125, 207, 80, 255, 255])); self.assertEqual(m.zmm[15], model(SRC1, SRC2, OLD, ALL, 1, 255))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 15: pack_f(SRC1), 16: pack_f(SRC2)})
                m.step(dec(mod, [98, 179, 5, 73, 80, 192, 0])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x5555, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 5: pack_f(SRC1), 20: pack_f(SRC2)})
                m.step(dec(mod, [98, 51, 85, 75, 80, 204, 10])); self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0, 10))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98, 179, 101, 74, 80, 217, 5])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, ALL, 0, 5))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98, 179, 101, 74, 80, 217, 5])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, 0xAAAA, 0, 5))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x04: min, selected sign
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 4]))
            self.assertEqual(unpack_f(m.zmm[2]), [-2.5, -2.25, -4.5, -0.125, -0.5, -512.0, -3.0, -7.75, -0.125, -1.0, -16.5, -0.375, -2.0, -64.0, -0.0625, -9.5])
            # imm 0x09: max, positive sign
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 9]))
            self.assertEqual(unpack_f(m.zmm[2]), [1.5, 1.75, 4.0, 0.5, 0.25, 1024.0, 3.0, 7.75, 0.25, 1.0, 16.5, 0.375, 2.0, 32.0, 0.0625, 9.5])
            # imm 0x0F: absmax, negative sign; magnitude ties (3/-3, -7.75/7.75, -1/1, 16.5/-16.5, -0.375/0.375, 2/-2, 0.0625/-0.0625, -9.5/9.5) pick positive then negated
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 15]))
            self.assertEqual(unpack_f(m.zmm[2]), [-2.5, -2.25, -4.5, -0.5, -0.5, -1024.0, -3.0, -7.75, -0.25, -1.0, -16.5, -0.375, -2.0, -64.0, -0.0625, -9.5])
            # imm 0x00: min, first-source sign
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 0]))
            self.assertEqual(unpack_f(m.zmm[2]), [2.5, -2.25, 4.5, -0.125, -0.5, 512.0, 3.0, -7.75, 0.125, -1.0, 16.5, -0.375, 2.0, -64.0, 0.0625, -9.5])
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 5])); self.assertEqual(m.zmm[2], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 202, 80, 209, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98, 179, 101, 74, 80, 209, 4]))
            self.assertEqual(unpack_f(m.zmm[2]), OLD[:15] + [-9.5])
    def test_specials(self):
        # src1 bits, src2 bits, imm, expected bits (hand computed)
        cases = [
            (0x00000000, 0x80000000, 0x04, 0x80000000),  # min: -0 below +0
            (0x00000000, 0x80000000, 0x05, 0x00000000),  # max: +0
            (0x00000000, 0x80000000, 0x06, 0x80000000),  # absmin tie: negative
            (0x00000000, 0x80000000, 0x07, 0x00000000),  # absmax tie: positive
            (0x40000000, 0xC0000000, 0x06, 0xC0000000),  # absmin tie 2/-2: negative
            (0x40000000, 0xC0000000, 0x07, 0x40000000),  # absmax tie: positive
            (0x7F800000, 0x3F800000, 0x04, 0x3F800000),  # min inf/1
            (0xFF800000, 0xBF800000, 0x05, 0xBF800000),  # max -inf/-1
            (0x00000001, 0x80000002, 0x06, 0x00000001),  # absmin subnormals
            (0x00000001, 0x80000002, 0x07, 0x80000002),  # absmax subnormals, selected sign
            (0x7FC00001, 0x40000000, 0x04, 0x40000000),  # lone qNaN src1 selects src2
            (0x40000000, 0xFFC00002, 0x0D, 0xC0000000),  # lone qNaN src2, max, negative sign
            (0x7FC00001, 0xFFC00002, 0x08, 0x7FC00001),  # two qNaNs select src1, positive sign
            (0x7FC00001, 0xFFC00002, 0x0C, 0xFFC00001),  # two qNaNs, negative sign applied
            (0x7F800001, 0x40000000, 0x0C, 0x7FC00001),  # sNaN src1 quieted, no sign control
            (0x40000000, 0xFF800003, 0x08, 0xFFC00003),  # sNaN src2 quieted, no sign control
            (0x7F800001, 0xFFC00002, 0x04, 0x7FC00001),  # sNaN beats qNaN
            (0xFFC00002, 0x7F800001, 0x04, 0x7FC00001),  # sNaN in src2 beats qNaN src1
        ]
        for mod in MODULES:
            for a, b, imm, expected in cases:
                m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_bits([a] * 16), 17: pack_bits([b] * 16)})
                m.step(dec(mod, [98, 179, 101, 74, 80, 209, imm]))
                self.assertEqual(unpack_bits(m.zmm[2]), [expected] * 16, (hex(a), hex(b), hex(imm)))
if __name__ == "__main__": unittest.main()
