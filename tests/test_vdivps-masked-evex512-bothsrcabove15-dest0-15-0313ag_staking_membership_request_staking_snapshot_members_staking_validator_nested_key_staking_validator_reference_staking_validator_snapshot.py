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
SRC1 = [1086324736, 3239051264, 1065353216, 3212836864, 0, 2147483648, 2139095040, 4286578688, 1120403456, 1080033280, 2139095040, 3204448256, 2143289344, 1900671690, 228737632, 1088421888]
SRC2 = [1077936128, 1073741824, 0, 2147483648, 0, 1084227584, 1073741824, 0, 1090519040, 1056964608, 2139095040, 2139095040, 1073741824, 786163455, 1343554297, 3221225472]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def div_lane(a_bits, b_bits):
    fa = struct.unpack("<f", struct.pack("<I", a_bits))[0]
    fb = struct.unpack("<f", struct.pack("<I", b_bits))[0]
    if fa != fa or fb != fb: return 0x7FC00000
    if fb == 0.0:
        if fa == 0.0: return 0x7FC00000
        return ((a_bits ^ b_bits) & 0x80000000) | 0x7F800000
    q = fa / fb
    if q != q: return 0x7FC00000
    try: return struct.unpack("<I", struct.pack("<f", q))[0]
    except OverflowError: return (0x80000000 if q < 0 else 0) | 0x7F800000
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(div_lane(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 94, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 94, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 94, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 65, 94, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 67, 94, 204], 9, ('x', 20), 467, 6), ([98, 17, 92, 197, 94, 197], 8, ('x', 29), 333, 6), ([98, 177, 28, 70, 94, 251], 7, ('x', 19), 454, 6), ([98, 177, 12, 68, 94, 221], 3, ('x', 21), 484, 6), ([98, 49, 100, 66, 94, 230], 12, ('x', 22), 306, 6), ([98, 177, 116, 65, 94, 201], 1, ('x', 17), 273, 6), ([98, 145, 60, 69, 94, 232], 5, ('x', 24), 389, 6), ([98, 49, 4, 71, 94, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 94, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 101), (4, 100), (4, 64), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 66, 94, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 194, 94, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 4, 199, 94, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 124, 65, 94, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 20, 67, 94, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 92, 197, 94, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 94, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[0], 0x40000000)   # 6/3 = 2.0
            self.assertEqual(lanes[1], 0xC0900000)   # -9/2 = -4.5
            self.assertEqual(lanes[2], 0x7F800000)   # 1/+0 = +Inf
            self.assertEqual(lanes[3], 0x7F800000)   # -1/-0 = +Inf
            self.assertEqual(lanes[4], 0x7FC00000)   # 0/0 = NaN
            self.assertEqual(lanes[5], 0x80000000)   # -0/5 = -0
            self.assertEqual(lanes[7], 0xFF800000)   # -Inf/+0 = -Inf
            self.assertEqual(lanes[10], 0x7FC00000)  # Inf/Inf = NaN
            self.assertEqual(lanes[11], 0x80000000)  # -0.5/Inf = -0
            self.assertEqual(lanes[13], 0x7F800000)  # overflow = +Inf
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 94, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 94, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 94, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0xC0600000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
