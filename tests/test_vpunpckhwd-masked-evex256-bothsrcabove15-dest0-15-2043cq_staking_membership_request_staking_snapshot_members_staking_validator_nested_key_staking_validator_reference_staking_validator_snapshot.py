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
SRC1 = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191]
SRC2 = [32768, 33314, 33860, 34406, 34952, 35498, 36044, 36590, 37136, 37682, 38228, 38774, 39320, 39866, 40412, 40958]
OLD = [61440, 61697, 61954, 62211, 62468, 62725, 62982, 63239, 63496, 63753, 64010, 64267, 64524, 64781, 65038, 65295]
def model(src1, src2, old, mask, z):
    unpacked = [0] * 16
    for half in range(2):
        for i in range(4):
            unpacked[half * 8 + 2 * i] = src1[half * 8 + 4 + i]
            unpacked[half * 8 + 2 * i + 1] = src2[half * 8 + 4 + i]
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(unpacked[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 105, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 105, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 105, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 105, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 105, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 105, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 105, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 105, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 105, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 105, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 105, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 105, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhwd", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 105, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 224), (4, 226), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 1114111, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 34, 105, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 162, 105, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 167, 105, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 33, 105, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 16, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 35, 105, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 16, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 165, 105, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 105, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, SRC2[4])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 112) & 0xFFFF, SRC2[7])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFF, OLD[8])
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, SRC2[15])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 105, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 162, 105, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 105, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFF, 0))
if __name__ == "__main__": unittest.main()
