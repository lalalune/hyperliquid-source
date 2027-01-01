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
SRC1 = [1065353216, 1069547520, 3221225472, 0, 2147483648, 2139095040, 4286578688, 2143289345, 2139095041, 1065353216, 1120403456, 1, 3217031168, 8388609, 2139095039, 1056964608]
SRC2 = [1073741824, 3204448256, 1063675494, 2139095040, 4286578688, 4286578688, 1077936128, 2139095040, 2139095040, 2143289346, 1123942400, 1065353216, 3217031168, 3250585600, 1065353216, 2147483649]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def fscale(a, b):
    import math
    sa, sb = a >> 31, b >> 31
    ea, eb = (a >> 23) & 0xFF, (b >> 23) & 0xFF
    fa, fb = a & 0x7FFFFF, b & 0x7FFFFF
    if ea == 0xFF and fa:
        if fa & 0x400000 and eb == 0xFF and not fb: return 0x7F800000 if not sb else 0
        return a | 0x400000
    if eb == 0xFF and fb: return b | 0x400000
    if ea == 0xFF: return 0xFFC00000 if eb == 0xFF and sb else a
    if not (ea or fa): return 0xFFC00000 if eb == 0xFF and not sb else a
    if eb == 0xFF: return (sa << 31) | (0x7F800000 if not sb else 0)
    n = math.floor(struct.unpack("<f", struct.pack("<I", b))[0])
    m, e = (fa | 0x800000, ea - 150 + n) if ea else (fa, -149 + n)
    lead = e + m.bit_length() - 1
    if lead > 127: return (sa << 31) | 0x7F800000
    if lead >= -126: return (sa << 31) | ((lead + 127) << 23) | ((m << (24 - m.bit_length())) & 0x7FFFFF)
    shift = -(e + 149)
    if shift <= 0: return (sa << 31) | (m << (-shift))
    if shift > 25: return sa << 31
    q, r = divmod(m, 1 << shift); half = 1 << (shift - 1)
    if r > half or (r == half and q & 1): q += 1
    return (sa << 31) | q
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(fscale(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 44, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 44, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 44, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 44, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 44, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 44, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 44, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 44, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 44, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 44, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 44, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 44, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefps", ("x", a), b, 16, cc, size))
                base = [98, 178, 117, 66, 44, 210]
                bad = []
                for idx, val in [(1, 177), (1, 179), (1, 176), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 43), (4, 45), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 44, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 44, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 125, 65, 44, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 44, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 44, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[0], 0x40800000)  # 1.0 * 2**floor(2.0) = 4.0
            self.assertEqual(lanes[1], 0x3F400000)  # 1.5 * 2**floor(-0.5) = 0.75
            self.assertEqual(lanes[2], 0xC0000000)  # -2.0 * 2**floor(0.9) = -2.0
            self.assertEqual(lanes[3], 0xFFC00000)  # +0 with +Inf src2 indefinite QNaN
            self.assertEqual(lanes[4], 0x80000000)  # -0 with -Inf src2 returns src1
            self.assertEqual(lanes[5], 0xFFC00000)  # +Inf with -Inf src2 indefinite QNaN
            self.assertEqual(lanes[6], 0xFF800000)  # -Inf src1 finite src2 returns src1
            self.assertEqual(lanes[7], 0x7F800000)  # QNaN src1 with +Inf src2 = +Inf
            self.assertEqual(lanes[8], 0x7FC00001)  # SNaN src1 quieted even with +Inf src2
            self.assertEqual(lanes[9], 0x7FC00002)  # QNaN src2 payload kept
            self.assertEqual(lanes[10], 0x7F800000)  # 100.0 * 2**127 overflow to Inf
            self.assertEqual(lanes[11], 2)  # min denormal * 2**1
            self.assertEqual(lanes[12], 0xBEC00000)  # -1.5 * 2**floor(-1.5) = -0.375
            self.assertEqual(lanes[13], 1)  # just above half min denormal rounds up
            self.assertEqual(lanes[14], 0x7F800000)  # max finite * 2 overflow to Inf
            self.assertEqual(lanes[15], 0x3E800000)  # 0.5, negative denormal src2 floor -1, = 0.25
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack([0xFFC12345] + [0x3F800000] * 15), 18: pack([0xFF800000, 0x7F800001] + [0] * 14)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 32) - 1), 0)  # negative QNaN src1 with -Inf src2 = +0
            self.assertEqual((m.zmm[2] >> 32) & ((1 << 32) - 1), 0x7FC00001)  # SNaN src2 quieted
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack([0x00800000, 0x3F800000] + [0] * 14), 18: pack([0xC1C00000, 0xC0000000] + [0] * 14)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 32) - 1), 0)  # exact half min denormal ties to even zero
            self.assertEqual((m.zmm[2] >> 32) & ((1 << 32) - 1), 0x3E800000)  # 1.0 * 2**-2 = 0.25
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 44, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 44, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x3E800000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
