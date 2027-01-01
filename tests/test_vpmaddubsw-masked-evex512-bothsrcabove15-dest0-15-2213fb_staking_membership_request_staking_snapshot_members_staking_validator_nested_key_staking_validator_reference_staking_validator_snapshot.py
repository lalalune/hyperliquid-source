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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [255, 255, 255, 255, 1, 2, 0, 255, 11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254]
SRC2 = [127, 127, 128, 128, 3, 4, 127, 255, 7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 211, 8, 61, 114, 167, 220, 17, 70, 123, 176, 229, 26, 79, 132, 185, 238, 35, 88, 141, 194, 247, 44, 97, 150, 203, 0, 53, 106]
OLD = [61440, 61697, 61954, 62211, 62468, 62725, 62982, 63239, 63496, 63753, 64010, 64267, 64524, 64781, 65038, 65295, 16, 273, 530, 787, 1044, 1301, 1558, 1815, 2072, 2329, 2586, 2843, 3100, 3357, 3614, 3871]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            total = 0
            for h in range(2):
                b = src2[2 * lane + h]
                if b >= 128: b -= 256
                total += src1[2 * lane + h] * b
            out.append(max(-32768, min(32767, total)) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 4, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 4, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 4, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 4, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 4, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 4, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 4, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 4, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 4, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 4, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 4, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 4, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddubsw", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 4, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 3), (4, 5), (4, 64), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 305419896]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: packb(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 4, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: packb(SRC2)})
                m.step(dec(mod, [98, 178, 125, 65, 4, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: packb(SRC1), 20: packb(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 4, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={20: packb(SRC1), 29: packb(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 4, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 4, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x8000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0xFF01)
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 4, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x7FFF)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, 11)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFFFFFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 4, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 4, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
