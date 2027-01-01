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
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567]
S1 = [268435456, 268435457, 268435458, 268435459, 268435460, 268435461, 268435462, 268435463]
S2 = [536870912, 536870913, 536870914, 536870915, 536870916, 536870917, 536870918, 536870919]
def model(s1, s2, old, mask, z):
    inter = [s1[2], s2[2], s1[3], s2[3], s1[6], s2[6], s1[7], s2[7]]
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(inter[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 34, 21, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 162, 21, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 167, 21, 255], 15, ('x', 31), 511, 6), ([98, 177, 124, 33, 21, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 35, 21, 204], 9, ('x', 20), 467, 6), ([98, 17, 92, 165, 21, 197], 8, ('x', 29), 333, 6), ([98, 177, 28, 38, 21, 251], 7, ('x', 19), 454, 6), ([98, 177, 12, 36, 21, 221], 3, ('x', 21), 484, 6), ([98, 49, 100, 34, 21, 230], 12, ('x', 22), 306, 6), ([98, 177, 116, 33, 21, 201], 1, ('x', 17), 273, 6), ([98, 145, 60, 33, 21, 232], 5, ('x', 24), 385, 6), ([98, 49, 4, 39, 21, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpckhps", ("x", a), b, 32, cc, size))
                base = [98, 177, 116, 34, 21, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 20), (4, 0), (4, 54), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1048831, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 116, 34, 21, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 116, 162, 21, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(S1)})
                m.step(dec(mod, [98, 17, 4, 167, 21, 255]))
                self.assertEqual(m.zmm[15], model(S1, S1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xC3}, zmm={0: pack(OLD), 16: pack(S1)})
                m.step(dec(mod, [98, 177, 124, 33, 21, 192]))
                self.assertEqual(m.zmm[0], model(S1, S1, OLD, 0xC3, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 49, 20, 35, 21, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 20: pack(S1), 29: pack(S2)})
                m.step(dec(mod, [98, 17, 92, 165, 21, 197]))
                self.assertEqual(m.zmm[8], model(S1, S2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 116, 34, 21, 210]))
            got = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
            self.assertEqual(got, [S1[2], S2[2], S1[3], S2[3], S1[6], S2[6], S1[7], S2[7]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 116, 34, 21, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 116, 162, 21, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
