import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
SRC1 = [1090519040, 1094713344, 3233808384, 0, 1120403456, 3258187776, 1089470464, 1065353216, 3212836864, 1132462080, 1048576000, 3204448256, 1107558400, 1149239296, 3271557120, 1084227584]
SRC2 = [1073741824, 1082130432, 1077936128, 1084227584, 1082130432, 1091567616, 1056964608, 1090519040, 1073741824, 1098907648, 1056964608, 1048576000, 1093664768, 1107296256, 1082130432, 1073741824]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]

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
def qbits(a, b):
    if a & 0x7FFFFFFF == 0 and b & 0x7FFFFFFF == 0: return 0xFFC00000
    fa = struct.unpack("<f", struct.pack("<I", a))[0]
    fb = struct.unpack("<f", struct.pack("<I", b))[0]
    return struct.unpack("<I", struct.pack("<f", fa / fb))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(qbits(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFFFFFF)
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 94, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 94, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 94, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 65, 94, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 67, 94, 204], 9, ('x', 20), 467, 6), ([98, 17, 92, 197, 94, 197], 8, ('x', 29), 333, 6), ([98, 177, 28, 70, 94, 251], 7, ('x', 19), 454, 6), ([98, 177, 12, 68, 94, 221], 3, ('x', 21), 484, 6), ([98, 49, 100, 66, 94, 230], 12, ('x', 22), 306, 6), ([98, 177, 116, 65, 94, 201], 1, ('x', 17), 273, 6), ([98, 145, 60, 65, 94, 232], 5, ('x', 24), 385, 6), ([98, 49, 4, 71, 94, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 94, 210]
                bad = []
                for idx, val in [(1, 178), (1, 179), (1, 176), (1, 161), (1, 241), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 21), (4, 95), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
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
            lanes = [struct.unpack("<f", struct.pack("<I", (m.zmm[2] >> (32 * i)) & 0xFFFFFFFF))[0] for i in range(16)]
            self.assertEqual(lanes, [4.0, 3.0, -2.0, 0.0, 25.0, -5.0, 15.0, 0.125, -0.5, 16.0, 0.5, -2.0, 3.0, 32.0, -32.0, 2.5])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 94, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 94, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 94, 210]))
            self.assertEqual(struct.unpack("<f", struct.pack("<I", (m.zmm[2] >> 480) & 0xFFFFFFFF))[0], 2.5)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
            # specials in lane 0: 1/+0 = +inf, 0/0 = indefinite QNaN, finite/inf = +0
            for a_bits, b_bits, want in [(0x3F800000, 0, 0x7F800000), (0, 0, 0xFFC00000), (0x3F800000, 0x7F800000, 0), (0xBF800000, 0x80000000, 0x7F800000)]:
                s1 = [a_bits] + SRC1[1:]; s2 = [b_bits] + SRC2[1:]
                m = machine(mod, k={2: 1}, zmm={2: pack(OLD), 17: pack(s1), 18: pack(s2)})
                m.step(dec(mod, [98, 177, 116, 66, 94, 210]))
                self.assertEqual(m.zmm[2] & 0xFFFFFFFF, want)
if __name__ == "__main__": unittest.main()
