import sys, unittest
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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
OLD = [4096, 4097, 4098, 4099, 4100, 4101, 4102, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110, 4111, 4112, 4113, 4114, 4115, 4116, 4117, 4118, 4119, 4120, 4121, 4122, 4123, 4124, 4125, 4126, 4127]
S1 = [8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200, 8201, 8202, 8203, 8204, 8205, 8206, 8207, 8208, 8209, 8210, 8211, 8212, 8213, 8214, 8215, 8216, 8217, 8218, 8219, 8220, 8221, 8222, 8223]
S2 = [12288, 12289, 12290, 12291, 12292, 12293, 12294, 12295, 12296, 12297, 12298, 12299, 12300, 12301, 12302, 12303, 12304, 12305, 12306, 12307, 12308, 12309, 12310, 12311, 12312, 12313, 12314, 12315, 12316, 12317, 12318, 12319]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            src = s1 if lane % 2 == 0 else s2
            out.append(src[(lane // 8) * 8 + 4 + (lane % 8) // 2])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 105, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 105, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 105, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 105, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 105, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 105, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 105, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 105, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 105, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 105, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 105, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 105, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhwd", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 105, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 104), (4, 106), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2576980377, 858993459, 1103806595071, 1717986918]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 117, 66, 105, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 117, 194, 105, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 31: pack(S1)})
                m.step(dec(mod, [98, 17, 5, 199, 105, 255]))
                self.assertEqual(m.zmm[15], model(S1, S1, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0xC3C3C3C3}, zmm={0: pack(OLD), 16: pack(S1)})
                m.step(dec(mod, [98, 177, 125, 65, 105, 192]))
                self.assertEqual(m.zmm[0], model(S1, S1, OLD, 0xC3C3C3C3, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 29: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 49, 21, 67, 105, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: pack(OLD), 20: pack(S1), 29: pack(S2)})
                m.step(dec(mod, [98, 17, 93, 197, 105, 197]))
                self.assertEqual(m.zmm[8], model(S1, S2, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 66, 105, 210]))
            words = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(words[:8], [S1[4], S2[4], S1[5], S2[5], S1[6], S2[6], S1[7], S2[7]])
            self.assertEqual(words[8:16], [S1[12], S2[12], S1[13], S2[13], S1[14], S2[14], S1[15], S2[15]])
            self.assertEqual(words[24:], [S1[28], S2[28], S1[29], S2[29], S1[30], S2[30], S1[31], S2[31]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 66, 105, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 194, 105, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
