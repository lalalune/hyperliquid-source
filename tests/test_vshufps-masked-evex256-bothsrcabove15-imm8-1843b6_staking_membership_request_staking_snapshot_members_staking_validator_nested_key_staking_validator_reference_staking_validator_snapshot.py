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
OLD = [286326784, 286327041, 320012802, 320013059, 353698820, 353699077, 387384838, 387385095]
SRC1 = [1515847680, 1532690689, 1515848194, 1532691203, 1583219716, 1600062725, 1583220230, 1600063239]
SRC2 = [2779054208, 2779054465, 2812740226, 2812740483, 2779055236, 2779055493, 2812741254, 2812741511]
def model(src1, src2, old, imm, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = (lane & 4) | ((imm >> (2 * (lane & 3))) & 3)
            out.append((src1 if lane & 3 < 2 else src2)[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 108, 34, 198, 209, 27], 2, ('x', 17), 74162, 7), ([98, 177, 108, 162, 198, 209, 27], 2, ('x', 17), 74170, 7), ([98, 49, 4, 167, 198, 248, 255], 15, ('x', 16), 131071, 7), ([98, 145, 124, 33, 198, 199, 0], 0, ('x', 31), 65537, 7), ([98, 49, 52, 35, 198, 204, 39], 9, ('x', 20), 103027, 7), ([98, 17, 92, 165, 198, 197, 147], 8, ('x', 29), 84285, 7), ([98, 177, 28, 38, 198, 251, 228], 7, ('x', 19), 118342, 7), ([98, 177, 12, 36, 198, 221, 78], 3, ('x', 21), 124132, 7), ([98, 49, 100, 34, 198, 230, 57], 12, ('x', 22), 78738, 7), ([98, 177, 116, 33, 198, 201, 27], 1, ('x', 17), 70065, 7), ([98, 177, 124, 33, 198, 232, 198], 5, ('x', 16), 68705, 7), ([98, 17, 4, 39, 198, 215, 85], 10, ('x', 31), 128343, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufps", ("x", a), b, 8, cc, size))
                base = [98, 177, 108, 34, 198, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 236), (2, 104), (2, 109), (2, 110), (2, 111), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 199), (4, 0), (4, 4), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1048831, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 108, 34, 198, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 108, 162, 198, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98, 49, 4, 167, 198, 248, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC2, OLD, 0xFF, 0xFF, 1))
                m = machine(mod, k={1: 0xC3}, zmm={0: pack(OLD), 16: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98, 145, 124, 33, 198, 199, 0]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x00, 0xC3, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 25: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 52, 35, 198, 204, 39]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0x27, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 92, 165, 198, 197, 147]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0x93, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98, 177, 108, 34, 198, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, 0xFF, 0))
            # imm 0x1B fields 3,2,1,0: lane0 src1[3] lane1 src1[2] lane2 src2[1] lane3 src2[0]
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC1[3])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC1[2])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, SRC2[1])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC2[0])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC1[7])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFF, SRC2[5])
            self.assertEqual((m.zmm[2] >> 224) & 0xFFFFFFFF, SRC2[4])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98, 177, 108, 34, 198, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98, 177, 108, 162, 198, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 18: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98, 177, 108, 162, 198, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, 0xAA, 1))
if __name__ == "__main__": unittest.main()
