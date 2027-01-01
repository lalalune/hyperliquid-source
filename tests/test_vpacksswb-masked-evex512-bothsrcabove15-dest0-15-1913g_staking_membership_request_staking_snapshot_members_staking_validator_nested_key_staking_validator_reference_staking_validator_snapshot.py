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
OLD = [64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127]
A = [127, 128, -128, -129, 32767, -32768, 0, 1, -1, 126, -127, 255, -255, 1000, -1000, 64, -300, -263, -226, -189, -152, -115, -78, -41, -4, 33, 70, 107, 144, 181, 218, 255]
B = [-129, 127, 128, -128, -32768, 32767, 2, -2, 300, -300, 0, 127, -128, 129, -130, 42, -400, -347, -294, -241, -188, -135, -82, -29, 24, 77, 130, 183, 236, 289, 342, 395]
def model(a, b, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            w = a[lane] if lane < 32 else b[lane - 32]
            out.append(max(-128, min(127, w)) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packb(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 99, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 99, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 99, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 99, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 99, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 99, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 99, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 99, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 99, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 99, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 99, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 99, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpacksswb", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 99, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 98), (4, 100), (4, 107), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 11068046444225730969, 3689348814741910323, 1199038364791120855039, 7378697629483820646]:
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(A), 18: packw(B)})
                    m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(A), 18: packw(B)})
                    m.step(dec(mod, [98, 177, 117, 194, 99, 210]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: packb(OLD), 31: packw(A)})
                m.step(dec(mod, [98, 17, 5, 199, 99, 255]))
                self.assertEqual(m.zmm[15], model(A, A, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0xC3C3C3C3C3C3C3C3}, zmm={0: packb(OLD), 16: packw(B)})
                m.step(dec(mod, [98, 177, 125, 65, 99, 192]))
                self.assertEqual(m.zmm[0], model(B, B, OLD, 0xC3C3C3C3C3C3C3C3, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: packb(OLD), 29: packw(A), 20: packw(B)})
                m.step(dec(mod, [98, 49, 21, 67, 99, 204]))
                self.assertEqual(m.zmm[9], model(A, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={8: packb(OLD), 20: packw(A), 29: packw(B)})
                m.step(dec(mod, [98, 17, 93, 197, 99, 197]))
                self.assertEqual(m.zmm[8], model(A, B, OLD, (1 << 64) - 1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: packb(OLD), 17: packw(A), 18: packw(B)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            got = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(got[:8], [127, 127, 0x80, 0x80, 127, 0x80, 0, 1])
            self.assertEqual(got[32:40], [0x80, 127, 127, 0x80, 0x80, 127, 2, 0xFE])
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(A), 18: packw(B)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            self.assertEqual(m.zmm[2], packb(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(A), 18: packw(B)})
            m.step(dec(mod, [98, 177, 117, 194, 99, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
