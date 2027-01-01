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
SRC1 = [1056964608, 1073741824, 1080033280, 1084227584, 1087373312, 1090519040, 1092091904, 1093664768, 1095237632, 1096810496, 1098383360, 1099431936, 1100218368, 1101004800, 1101791232, 1102577664]
SRC2 = [1048576000, 1056964608, 1061158912, 1065353216, 1067450368, 1069547520, 1071644672, 1073741824, 1074790400, 1075838976, 1076887552, 1077936128, 1078984704, 1080033280, 1081081856, 1082130432]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        a = struct.unpack("<f", struct.pack("<I", s1[lane] & ((1 << 32) - 1)))[0]
        b = struct.unpack("<f", struct.pack("<I", s2[lane] & ((1 << 32) - 1)))[0]
        computed = struct.unpack("<I", struct.pack("<f", a + b))[0]
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 88, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 88, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 88, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 65, 88, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 67, 88, 204], 9, ('x', 20), 467, 6), ([98, 17, 92, 197, 88, 197], 8, ('x', 29), 333, 6), ([98, 177, 28, 70, 88, 251], 7, ('x', 19), 454, 6), ([98, 177, 12, 68, 88, 221], 3, ('x', 21), 484, 6), ([98, 49, 100, 66, 88, 230], 12, ('x', 22), 306, 6), ([98, 177, 116, 65, 88, 201], 1, ('x', 17), 273, 6), ([98, 145, 60, 65, 88, 232], 5, ('x', 24), 385, 6), ([98, 49, 4, 71, 88, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaddps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 88, 210]
                bad = []
                for idx, val in [(1, 178), (1, 179), (1, 176), (1, 161), (1, 241), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 87), (4, 89), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 66, 88, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 194, 88, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 4, 199, 88, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 124, 65, 88, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 20, 67, 88, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 92, 197, 88, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 88, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [1061158912, 1075838976, 1082654720, 1086324736, 1089994752, 1092091904, 1093926912, 1095761920, 1097596928, 1099169792, 1100087296, 1101004800, 1101922304, 1102839808, 1103757312, 1104674816])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 88, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 88, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 88, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x41d80000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
