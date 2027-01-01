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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [16, 53, 90, 127, 164, 201, 238, 19, 56, 93, 130, 167, 204, 241, 22, 59, 96, 133, 170, 207, 244, 25, 62, 99, 136, 173, 210, 247, 28, 65, 102, 139, 176, 213, 250, 31, 68, 105, 142, 179, 216, 253, 34, 71, 108, 145, 182, 219, 0, 37, 74, 111, 148, 185, 222, 3, 40, 77, 114, 151, 188, 225, 6, 43]
SRC2 = [240, 211, 182, 153, 124, 95, 66, 37, 8, 235, 206, 177, 148, 119, 90, 61, 32, 3, 230, 201, 172, 143, 114, 85, 56, 27, 254, 225, 196, 167, 138, 109, 80, 51, 22, 249, 220, 191, 162, 133, 104, 75, 46, 17, 244, 215, 186, 157, 128, 99, 70, 41, 12, 239, 210, 181, 152, 123, 94, 65, 36, 7, 234, 205]
OLD = [160, 173, 186, 199, 212, 225, 238, 251, 8, 21, 34, 47, 60, 73, 86, 99, 112, 125, 138, 151, 164, 177, 190, 203, 216, 229, 242, 255, 12, 25, 38, 51, 64, 77, 90, 103, 116, 129, 142, 155, 168, 181, 194, 207, 220, 233, 246, 3, 16, 29, 42, 55, 68, 81, 94, 107, 120, 133, 146, 159, 172, 185, 198, 211]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append((src1[lane] - src2[lane]) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 248, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 66, 248, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 248, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 248, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 248, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 248, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 248, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 248, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 248, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 248, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 248, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 248, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 248, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubb", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 248, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 247), (4, 249), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 255, 1199038364791120855039, 1311768467463790320]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 248, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 248, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 248, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 65, 248, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 64, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 248, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 248, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1 << 64) - 1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 248, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, (SRC1[1] - SRC2[1]) & 0xFF)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 24) & 0xFF, (SRC1[3] - SRC2[3]) & 0xFF)
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 248, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, 0x20)
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, (SRC1[63] - SRC2[63]) & 0xFF)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 248, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 248, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 248, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1 << 64) - 1, 0))
if __name__ == "__main__": unittest.main()
