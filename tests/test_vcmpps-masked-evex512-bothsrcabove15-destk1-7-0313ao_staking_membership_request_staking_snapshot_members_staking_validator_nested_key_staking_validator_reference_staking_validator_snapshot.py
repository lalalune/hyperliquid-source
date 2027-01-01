import math, struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [1065353216, 3212836864, 0, 2147483648, 2139095040, 4286578688, 2143289344, 2139095041, 1073741824, 1056964608, 3223322624, 1065353216, 4290772992, 1, 1077936128, 3204448256]
SRC2 = [1065353216, 1065353216, 2147483648, 0, 2139095040, 2139095040, 1065353216, 1065353216, 1065353216, 1073741824, 3223322624, 2143289344, 2143289344, 0, 3225419776, 3204448256]
def f32(bits):
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]
def pred_bit(imm, a_bits, b_bits):
    a = f32(a_bits); b = f32(b_bits)
    unord = math.isnan(a) or math.isnan(b)
    eq = not unord and a == b
    lt = not unord and a < b
    le = not unord and a <= b
    neq_oq = not unord and a != b
    ge = not unord and a >= b
    gt = not unord and a > b
    # 0 eq_oq 1 lt_os 2 le_os 3 unord_q 4 neq_uq 5 nlt_us 6 nle_us
    # 7 ord_q 8 eq_uq 9 nge_us 10 ngt_us 11 false_oq 12 neq_oq
    # 13 ge_os 14 gt_os 15 true_uq 16 eq_os 17 lt_oq 18 le_oq
    # 19 unord_s 20 neq_us 21 nlt_uq 22 nle_uq 23 ord_s 24 eq_us
    # 25 nge_uq 26 ngt_uq 27 false_os 28 neq_os 29 ge_oq 30 gt_oq
    # 31 true_us (signaling/quiet share the result bit)
    return [eq, lt, le, unord, unord or neq_oq, unord or ge, unord or gt, not unord, unord or eq, unord or lt, unord or le, False, neq_oq, ge, gt, True, eq, lt, le, unord, unord or neq_oq, unord or ge, unord or gt, not unord, unord or eq, unord or lt, unord or le, False, neq_oq, ge, gt, True][imm]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(16):
        if pred_bit(imm, s1[lane], s2[lane]) and (writemask >> lane) & 1:
            out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 67, 194, 210, 0], 2, ('x', 18), 275, 7), ([98, 177, 124, 71, 194, 200, 1], 1, ('x', 16), 775, 7), ([98, 145, 4, 65, 194, 255, 7], 7, ('x', 31), 4081, 7), ([98, 177, 20, 69, 194, 220, 2], 3, ('x', 20), 1493, 7), ([98, 145, 92, 66, 194, 237, 3], 5, ('x', 29), 1858, 7), ([98, 177, 28, 70, 194, 227, 4], 4, ('x', 19), 2502, 7), ([98, 177, 100, 68, 194, 246, 5], 6, ('x', 22), 2868, 7), ([98, 145, 60, 65, 194, 208, 6], 2, ('x', 24), 3457, 7), ([98, 177, 116, 67, 194, 210, 31], 2, ('x', 18), 16147, 7), ([98, 177, 116, 67, 194, 210, 8], 2, ('x', 18), 4371, 7), ([98, 177, 116, 67, 194, 210, 16], 2, ('x', 18), 8467, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmpps", ("k", a), b, 16, cc, size))
                base = [98, 177, 116, 67, 194, 210, 0]
                bad = []
                for idx, val in [(1, 241), (1, 49), (1, 161), (1, 178), (1, 179), (1, 176), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 195), (3, 3), (3, 35), (3, 99), (3, 83), (3, 75), (3, 64), (4, 30), (4, 0), (4, 198), (5, 146), (5, 18), (5, 194), (6, 32), (6, 255), (6, 128)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(32):
                    for mask in [0, (1 << 16) - 1, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: (1 << 16) - 1, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 177, 116, 67, 194, 210, imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: (1 << 16) - 1}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 124, 71, 194, 200, 1]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, (1 << 16) - 1, 1))
                m = machine(mod, k={1: 0xAAAA}, zmm={31: pack(SRC2)})
                m.step(dec(mod, [98, 145, 4, 65, 194, 255, 7]))
                self.assertEqual(m.k[7], model(SRC2, SRC2, 0xAAAA, 7))
                m = machine(mod, k={5: 0x5555}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 177, 20, 69, 194, 220, 2]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555, 2))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={2: 0xF0F0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 177, 116, 66, 194, 210, 4]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xF0F0, 4))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 16) - 1
            one = 0x3F800000; two = 0x40000000; qnan = 0x7FC00000; snan = 0x7F800001
            # hand-computed masks over SRC1/SRC2 lanes
            self.assertEqual(model(SRC1, SRC2, full, 0), 0x841D)
            self.assertEqual(model(SRC1, SRC2, full, 1), 0x0222)
            self.assertEqual(model(SRC1, SRC2, full, 3), 0x18C0)
            # unordered: 1.0 vs qNaN
            for imm, want in [(0, 0), (3, full), (4, full), (5, full), (6, full), (7, 0), (8, full), (9, full), (11, 0), (12, 0), (15, full), (19, full), (23, 0), (24, full), (27, 0), (28, 0), (31, full)]:
                m = machine(mod, k={3: full}, zmm={17: pack([one] * 16), 18: pack([qnan] * 16)})
                m.step(dec(mod, [98, 177, 116, 67, 194, 210, imm])); self.assertEqual(m.k[2], want, imm)
            # signaling NaN is still unordered for the result bit
            m = machine(mod, k={3: full}, zmm={17: pack([snan] * 16), 18: pack([one] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 3])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([snan] * 16), 18: pack([one] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 0])); self.assertEqual(m.k[2], 0)
            # -0.0 equals +0.0, neither is less
            for imm, want in [(0, full), (1, 0), (2, full), (12, 0), (13, full)]:
                m = machine(mod, k={3: full}, zmm={17: pack([0x80000000] * 16), 18: pack([0] * 16)})
                m.step(dec(mod, [98, 177, 116, 67, 194, 210, imm])); self.assertEqual(m.k[2], want, imm)
            # ordered 1.0 vs 2.0 and 2.0 vs 1.0
            for imm, want in [(1, full), (9, full), (13, 0), (14, 0), (5, 0)]:
                m = machine(mod, k={3: full}, zmm={17: pack([one] * 16), 18: pack([two] * 16)})
                m.step(dec(mod, [98, 177, 116, 67, 194, 210, imm])); self.assertEqual(m.k[2], want, imm)
            for imm, want in [(14, full), (5, full), (1, 0), (10, 0)]:
                m = machine(mod, k={3: full}, zmm={17: pack([two] * 16), 18: pack([one] * 16)})
                m.step(dec(mod, [98, 177, 116, 67, 194, 210, imm])); self.assertEqual(m.k[2], want, imm)
            # +inf equals +inf, not less
            m = machine(mod, k={3: full}, zmm={17: pack([0x7F800000] * 16), 18: pack([0x7F800000] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 0])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([0x7F800000] * 16), 18: pack([0x7F800000] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 1])); self.assertEqual(m.k[2], 0)
            # false predicate gives 0, true predicate gives writemask
            m = machine(mod, k={3: full}, zmm={17: pack([one] * 16), 18: pack([one] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 11])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAA}, zmm={17: pack([one] * 16), 18: pack([two] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 15])); self.assertEqual(m.k[2], 0xAAAA)
            # writemask clear bits zeroed, never merged with old dest
            m = machine(mod, k={2: full, 3: 0}, zmm={17: pack([one] * 16), 18: pack([one] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 15])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: full, 3: 1 << 15}, zmm={17: pack([one] * 16), 18: pack([one] * 16)})
            m.step(dec(mod, [98, 177, 116, 67, 194, 210, 15])); self.assertEqual(m.k[2], 1 << 15)
if __name__ == "__main__": unittest.main()
