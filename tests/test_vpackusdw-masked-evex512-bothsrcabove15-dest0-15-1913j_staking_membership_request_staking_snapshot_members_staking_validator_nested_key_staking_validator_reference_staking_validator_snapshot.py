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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
OLD = [16384, 16385, 16386, 16387, 16388, 16389, 16390, 16391, 16392, 16393, 16394, 16395, 16396, 16397, 16398, 16399, 16400, 16401, 16402, 16403, 16404, 16405, 16406, 16407, 16408, 16409, 16410, 16411, 16412, 16413, 16414, 16415]
S1 = [-1, 0, 1, 65535, 65536, 70000, -2147483648, 2147483647, 12345, -12345, 65534, 2, 100000, -100000, 42, 65535]
S2 = [2147483647, -2147483648, 65536, 65535, 0, -1, 999, 888, 777, 666, 555, 444, 333, 222, 111, 0]
def sat(v): return 0 if v < 0 else 65535 if v > 65535 else v
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            block, within = lane // 8, lane % 8
            src = s1 if within < 4 else s2
            out.append(sat(src[block * 4 + within % 4]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 43, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 43, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 43, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 43, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 43, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 43, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 43, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 43, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 43, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 43, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 43, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 43, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackusdw", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 43, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 42), (4, 0), (4, 107), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2576980377, 858993459, 1103806595071, 1717986918]:
                    m = machine(mod, k={2: mask}, zmm={2: packw(OLD), 17: packd(S1), 18: packd(S2)})
                    m.step(dec(mod, [98, 178, 117, 66, 43, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packw(OLD), 17: packd(S1), 18: packd(S2)})
                    m.step(dec(mod, [98, 178, 117, 194, 43, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: packw(OLD), 31: packd(S1)})
                m.step(dec(mod, [98, 18, 5, 199, 43, 255]))
                self.assertEqual(m.zmm[15], model(S1, S1, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0xC3C3C3C3}, zmm={0: packw(OLD), 16: packd(S1)})
                m.step(dec(mod, [98, 178, 125, 65, 43, 192]))
                self.assertEqual(m.zmm[0], model(S1, S1, OLD, 0xC3C3C3C3, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: packw(OLD), 29: packd(S1), 20: packd(S2)})
                m.step(dec(mod, [98, 50, 21, 67, 43, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: packw(OLD), 20: packd(S1), 29: packd(S2)})
                m.step(dec(mod, [98, 18, 93, 197, 43, 197]))
                self.assertEqual(m.zmm[8], model(S1, S2, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: packw(OLD), 17: packd(S1), 18: packd(S2)})
            m.step(dec(mod, [98, 178, 117, 66, 43, 210]))
            w = lambda i: (m.zmm[2] >> (16 * i)) & 0xFFFF
            self.assertEqual([w(i) for i in range(8)], [0, 0, 1, 65535, 65535, 0, 65535, 65535])
            self.assertEqual(w(8), 65535)   # src1 dword4 65536 saturates, second 128 lane
            self.assertEqual(w(14), 999)    # src2 dword6
            self.assertEqual(w(31), 0)      # src2 dword15
            m = machine(mod, k={2: 0}, zmm={2: packw(OLD), 17: packd(S1), 18: packd(S2)})
            m.step(dec(mod, [98, 178, 117, 66, 43, 210]))
            self.assertEqual(m.zmm[2], packw(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packw(OLD), 17: packd(S1), 18: packd(S2)})
            m.step(dec(mod, [98, 178, 117, 194, 43, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
