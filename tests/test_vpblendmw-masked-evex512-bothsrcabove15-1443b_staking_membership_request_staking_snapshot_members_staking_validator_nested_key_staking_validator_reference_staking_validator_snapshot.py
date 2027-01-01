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
OLD = [4660, 9029, 13398, 17767, 22136, 26505, 30874, 35243, 39612, 43981, 48350, 52719, 57088, 61457, 290, 4659, 9028, 13397, 17766, 22135, 26504, 30873, 35242, 39611, 43980, 48349, 52718, 57087, 61456, 289, 4658, 9027]
T1 = [42240, 42497, 42754, 43011, 43268, 43525, 43782, 44039, 44296, 44553, 44810, 45067, 45324, 45581, 45838, 46095, 46352, 46609, 46866, 47123, 47380, 47637, 47894, 48151, 48408, 48665, 48922, 49179, 49436, 49693, 49950, 50207]
T2 = [65535, 65278, 65021, 64764, 64507, 64250, 63993, 63736, 63479, 63222, 62965, 62708, 62451, 62194, 61937, 61680, 61423, 61166, 60909, 60652, 60395, 60138, 59881, 59624, 59367, 59110, 58853, 58596, 58339, 58082, 57825, 57568]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(t2[lane])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 102, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 102, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 199, 102, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 102, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 67, 102, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 197, 102, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 102, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 102, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 102, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 102, 201], 1, ('x', 17), 273, 6), ([98, 178, 253, 65, 102, 232], 5, ('x', 16), 257, 6), ([98, 18, 133, 71, 102, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmw", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 66, 102, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 101), (4, 103), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 19088743]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 66, 102, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 194, 102, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 32) - 1}, zmm={15: pack(OLD), 31: pack(T1), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 133, 199, 102, 248]))
                self.assertEqual(m.zmm[15], model(T1, T2, OLD, (1 << 32) - 1, 1))
                m = machine(mod, k={1: 0xFF00FF00}, zmm={0: pack(OLD), 16: pack(T1), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 253, 65, 102, 199]))
                self.assertEqual(m.zmm[0], model(T1, T2, OLD, 0xFF00FF00, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 25: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 181, 67, 102, 204]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={1: (1 << 32) - 1}, zmm={1: pack(T1), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 245, 65, 102, 201]))
                self.assertEqual(m.zmm[1], model(T1, T1, OLD, (1 << 32) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0x0000000F}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 102, 210]))
            got = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(6)]
            self.assertEqual(got, [T2[0], T2[1], T2[2], T2[3], T1[4], T1[5]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 102, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 194, 102, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: (1 << 32) - 1}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 194, 102, 210]))
            self.assertEqual(m.zmm[2], pack(T2))
if __name__ == "__main__": unittest.main()
