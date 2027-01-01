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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
OLD = [286326784, 286327041, 320012802, 320013059, 353698820, 353699077, 387384838, 387385095, 421070856, 421071113, 454756874, 454757131, 488442892, 488443149, 522128910, 522129167]
SRC1 = [1515847680, 1532690689, 1515848194, 1532691203, 1583219716, 1600062725, 1583220230, 1600063239, 1515849736, 1532692745, 1515850250, 1532693259, 1583221772, 1600064781, 1583222286, 1600065295]
SRC2 = [2779054095, 2779054351, 2812740111, 2812740367, 2779055119, 2779055375, 2812741135, 2812741391, 2913798159, 2913798415, 2947484175, 2947484431, 2913799183, 2913799439, 2947485199, 2947485455]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            pos_in_lane = lane & 3
            out.append((s1 if pos_in_lane % 2 == 0 else s2)[(lane & 12) | (2 + (pos_in_lane >> 1))])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 21, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 21, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 21, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 65, 21, 192], 0, ('x', 16), 257, 6), ([98, 17, 20, 67, 21, 206], 9, ('x', 30), 467, 6), ([98, 17, 60, 197, 21, 193], 8, ('x', 25), 397, 6), ([98, 177, 100, 70, 21, 252], 7, ('x', 20), 310, 6), ([98, 177, 84, 68, 21, 222], 3, ('x', 22), 340, 6), ([98, 17, 44, 66, 21, 227], 12, ('x', 27), 418, 6), ([98, 177, 116, 65, 21, 203], 1, ('x', 19), 273, 6), ([98, 145, 28, 65, 21, 232], 5, ('x', 24), 449, 6), ([98, 49, 4, 71, 21, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpckhps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 21, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 20), (4, 0), (4, 198), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 66, 21, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 194, 21, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 4, 199, 21, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 124, 65, 21, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 30: pack(SRC2)})
                m.step(dec(mod, [98, 17, 20, 67, 21, 206]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 24: pack(SRC1), 25: pack(SRC2)})
                m.step(dec(mod, [98, 17, 60, 197, 21, 193]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 21, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFF, 0))
            # lane0 src1[2], lane1 src2[2], lane2 src1[3], lane3 src2[3]
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC1[2])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC2[2])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, SRC1[3])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC2[3])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC1[6])
            self.assertEqual((m.zmm[2] >> 224) & 0xFFFFFFFF, SRC2[7])
            self.assertEqual((m.zmm[2] >> 256) & 0xFFFFFFFF, SRC1[10])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC2[15])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 21, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 21, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 21, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
