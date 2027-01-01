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
SRC1 = [1098907648, 1092091904, 3226468352, 1120403456, 1056964608, 3237478400, 1107558400, 1074266112, 3263168512, 1099694080, 1065353216, 3200253952, 1111556096, 3242721280, 1085538304, 1117782016]
SRC2 = [1069547520, 3223322624, 1048576000, 1109393408, 3204448256, 1089994752, 1077936128, 1040187392, 3263168512, 1089470464, 3212836864, 1052770304, 1090781184, 3223322624, 1059061760, 3248488448]
OLD = [1148846080, 1148862464, 1148878848, 1148895232, 1148911616, 1148928000, 1148944384, 1148960768, 1148977152, 1148993536, 1149009920, 1149026304, 1149042688, 1149059072, 1149075456, 1149091840]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        a = struct.unpack("<f", struct.pack("<I", s1[lane]))[0]
        b = struct.unpack("<f", struct.pack("<I", s2[lane]))[0]
        computed = struct.unpack("<I", struct.pack("<f", a - b))[0]
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 92, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 92, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 92, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 65, 92, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 67, 92, 204], 9, ('x', 20), 467, 6), ([98, 17, 92, 197, 92, 197], 8, ('x', 29), 333, 6), ([98, 177, 28, 70, 92, 251], 7, ('x', 19), 454, 6), ([98, 177, 12, 68, 92, 221], 3, ('x', 21), 484, 6), ([98, 49, 100, 66, 92, 230], 12, ('x', 22), 306, 6), ([98, 177, 116, 65, 92, 201], 1, ('x', 17), 273, 6), ([98, 145, 60, 65, 92, 232], 5, ('x', 24), 385, 6), ([98, 49, 4, 71, 92, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsubps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 92, 210]
                bad = []
                for idx, val in [(1, 178), (1, 179), (1, 176), (1, 161), (1, 241), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 91), (4, 93), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 66, 92, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 194, 92, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 4, 199, 92, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 124, 65, 92, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 20, 67, 92, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 92, 197, 92, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 92, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [1097334784, 1094713344, 3227516928, 1114636288, 1065353216, 3245867008, 1106247680, 1073741824, 0, 1092616192, 1073741824, 3208642560, 1109393408, 3240099840, 1084227584, 1120403456])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 92, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 92, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 92, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x42c80000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
