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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def pack_qwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [255, 0, 128, 127, 1, 254, 16, 240, 11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254]
SRC2 = [0, 255, 127, 128, 254, 1, 240, 16, 5, 96, 187, 22, 113, 204, 39, 130, 221, 56, 147, 238, 73, 164, 255, 90, 181, 16, 107, 198, 33, 124, 215, 50, 141, 232, 67, 158, 249, 84, 175, 10, 101, 192, 27, 118, 209, 44, 135, 226, 61, 152, 243, 78, 169, 4, 95, 186, 21, 112, 203, 38, 129, 220, 55, 146]
OLD = [12321848580485677056, 12321848580485677313, 12321848580485677570, 12321848580485677827, 12321848580485678084, 12321848580485678341, 12321848580485678598, 12321848580485678855]
def model(src1, src2):
    out = 0
    for lane in range(8):
        total = sum(abs(src1[8*lane+i] - src2[8*lane+i]) for i in range(8))
        out |= (total & 0xFFFF) << (64 * lane)
    return out
class UnmaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 64, 246, 210], 2, ('x', 18), 272, 6), ([98, 17, 5, 64, 246, 255], 15, ('x', 31), 496, 6), ([98, 177, 125, 64, 246, 192], 0, ('x', 16), 256, 6), ([98, 49, 21, 64, 246, 204], 9, ('x', 20), 464, 6), ([98, 17, 93, 64, 246, 197], 8, ('x', 29), 320, 6), ([98, 177, 29, 64, 246, 251], 7, ('x', 19), 448, 6), ([98, 177, 13, 64, 246, 221], 3, ('x', 21), 480, 6), ([98, 49, 101, 64, 246, 230], 12, ('x', 22), 304, 6), ([98, 177, 117, 64, 246, 201], 1, ('x', 17), 272, 6), ([98, 145, 61, 64, 246, 232], 5, ('x', 24), 384, 6), ([98, 49, 5, 64, 246, 208], 10, ('x', 16), 496, 6), ([98, 17, 125, 64, 246, 247], 14, ('x', 31), 256, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsadbw", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 64, 246, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 0), (3, 32), (3, 96), (3, 65), (3, 66), (3, 71), (3, 192), (3, 80), (3, 72), (4, 245), (4, 247), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={2: pack_qwords(OLD), 17: pack_bytes(SRC1), 18: pack_bytes(SRC2)})
                m.step(dec(mod, [98, 177, 117, 64, 246, 210]))
                self.assertEqual(m.zmm[2], model(SRC1, SRC2))
                self.assertEqual(m.xmm[2], model(SRC1, SRC2) & ((1 << 128) - 1))
                m = machine(mod, zmm={31: pack_bytes(SRC1)})
                m.step(dec(mod, [98, 17, 5, 64, 246, 255]))
                self.assertEqual(m.zmm[15], 0)
                m = machine(mod, zmm={16: pack_bytes(SRC2)})
                m.step(dec(mod, [98, 177, 125, 64, 246, 192]))
                self.assertEqual(m.zmm[0], 0)
                m = machine(mod, zmm={29: pack_bytes(SRC1), 20: pack_bytes(SRC2)})
                m.step(dec(mod, [98, 49, 21, 64, 246, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2))
                m = machine(mod, zmm={20: pack_bytes(SRC1), 29: pack_bytes(SRC2)})
                m.step(dec(mod, [98, 17, 93, 64, 246, 197]))
                self.assertEqual(m.zmm[8], model(SRC2, SRC1))
                m = machine(mod, zmm={16: pack_bytes(SRC1), 31: pack_bytes(SRC2)})
                m.step(dec(mod, [98, 17, 125, 64, 246, 247]))
                self.assertEqual(m.zmm[14], model(SRC1, SRC2))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, zmm={2: pack_qwords(OLD), 17: pack_bytes(SRC1), 18: pack_bytes(SRC2)})
            m.step(dec(mod, [98, 177, 117, 64, 246, 210]))
            # lane0: 255+255+1+1+253+253+224+224 = 1466
            self.assertEqual(m.zmm[2] & 0xFFFF, 1466)
            for lane in range(8):
                self.assertEqual((m.zmm[2] >> (64*lane+16)) & ((1 << 48) - 1), 0)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2))
            # max sum: all 0xFF vs all 0x00 -> 8*255=2040 per qword
            m = machine(mod, zmm={17: (1 << 512) - 1, 18: 0})
            m.step(dec(mod, [98, 177, 117, 64, 246, 210]))
            self.assertEqual(m.zmm[2], pack_qwords([2040] * 8))
if __name__ == "__main__": unittest.main()
