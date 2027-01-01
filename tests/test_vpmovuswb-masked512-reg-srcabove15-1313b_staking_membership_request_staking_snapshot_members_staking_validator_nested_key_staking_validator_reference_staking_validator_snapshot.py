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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [32767, -32768, 255, 256, -1, 0, 1, 254, -255, 1000, -1000, 127, 128, -128, 300, -300, -500, -463, -426, -389, -352, -315, -278, -241, -204, -167, -130, -93, -56, -19, 18, 55]
S2 = [-400, -347, -294, -241, -188, -135, -82, -29, 24, 77, 130, 183, 236, 289, 342, 395, 448, 501, 554, 607, 660, 713, 766, 819, 872, 925, 978, 1031, 1084, 1137, 1190, 1243]
OLD = [160, 177, 194, 211, 228, 245, 6, 23, 40, 57, 74, 91, 108, 125, 142, 159, 176, 193, 210, 227, 244, 5, 22, 39, 56, 73, 90, 107, 124, 141, 158, 175]
def model(src, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(max(0, min(255, src[i])) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 16, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 16, 201], 1, ('x', 17), 10, 6), ([98, 226, 126, 73, 16, 192], 0, ('x', 16), 1, 6), ([98, 98, 126, 207, 16, 207], 7, ('x', 25), 15, 6), ([98, 66, 126, 75, 16, 199], 15, ('x', 24), 3, 6), ([98, 194, 126, 204, 16, 224], 8, ('x', 20), 12, 6), ([98, 226, 126, 77, 16, 211], 3, ('x', 18), 5, 6), ([98, 66, 126, 206, 16, 244], 12, ('x', 30), 14, 6), ([98, 226, 126, 74, 16, 250], 2, ('x', 23), 2, 6), ([98, 194, 126, 201, 16, 193], 9, ('x', 16), 9, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovuswb", ("x", a), b, 32, cc, size))
                base = [98, 226, 126, 74, 16, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 162), (1, 242), (1, 230), (1, 234), (2, 254), (2, 122), (2, 118), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 15), (4, 17), (4, 50), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 8589934591, 5, 4278255360, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={1: packb(OLD) | (0xFF << 256), 17: packw(S2)})
                    m.step(dec(mod, [98, 226, 126, 74, 16, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packb(OLD) | (0xFF << 256), 17: packw(S2)})
                    m.step(dec(mod, [98, 226, 126, 202, 16, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF0F0F0F0}, zmm={7: packb(OLD), 25: packw(S1)})
                m.step(dec(mod, [98, 98, 126, 207, 16, 207]))
                self.assertEqual(m.zmm[7], model(S1, OLD, 0xF0F0F0F0, 1))
                m = machine(mod, k={1: 0x3C3C3C3C}, zmm={0: packb(OLD), 16: packw(S1)})
                m.step(dec(mod, [98, 226, 126, 73, 16, 192]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0x3C3C3C3C, 0))
                m = machine(mod, k={3: 0x81818181}, zmm={15: packb(OLD), 24: packw(S2)})
                m.step(dec(mod, [98, 66, 126, 75, 16, 199]))
                self.assertEqual(m.zmm[15], model(S2, OLD, 0x81818181, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={1: packb(OLD), 17: packw(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 16, 201]))
            self.assertEqual([m.zmm[1] >> (8*i) & 0xFF for i in range(32)],
                             [max(0, min(255, v)) for v in S2])
            self.assertEqual(m.zmm[1] >> 256, 0)
            m = machine(mod, k={2: 1 << 31}, zmm={1: packb(OLD), 17: packw(S2)})
            m.step(dec(mod, [98, 226, 126, 202, 16, 201]))
            self.assertEqual(m.zmm[1], max(0, min(255, S2[31])) << (8*31))
            m = machine(mod, k={2: 1 << 32}, zmm={1: packb(OLD), 17: packw(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 16, 201]))
            self.assertEqual(m.zmm[1], packb(OLD))
if __name__ == "__main__": unittest.main()
