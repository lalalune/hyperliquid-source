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
OLD = [286326784, 286327041, 286327298, 286327555, 286327812, 286328069, 286328326, 286328583]
T1 = [2882396175, 2882396416, 2882396686, 2882396929, 2882397197, 2882397442, 2882397708, 2882397955]
T2 = [1515847680, 1515847937, 1515848194, 1515848451, 1515848708, 1515848965, 1515849222, 1515849479]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = t1[lane] & 0xF
            out.append(old[sel] if sel < 8 else t2[sel - 8])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 34, 126, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 162, 126, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 167, 126, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 33, 126, 192], 0, ('x', 16), 257, 6), ([98, 18, 53, 35, 126, 205], 9, ('x', 29), 403, 6), ([98, 18, 93, 165, 126, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 38, 126, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 36, 126, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 34, 126, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 33, 126, 201], 1, ('x', 17), 273, 6), ([98, 146, 125, 33, 126, 232], 5, ('x', 24), 257, 6), ([98, 18, 5, 39, 126, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), b, 4, cc, size))
                base = [98, 178, 117, 34, 126, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 125), (4, 118), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 4351, 165]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 34, 126, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 162, 126, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(T1)})
                m.step(dec(mod, [98, 18, 5, 167, 126, 255]))
                self.assertEqual(m.zmm[15], model(T1, T1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xF0}, zmm={0: pack(OLD), 16: pack(T1)})
                m.step(dec(mod, [98, 178, 125, 33, 126, 192]))
                self.assertEqual(m.zmm[0], model(T1, T1, OLD, 0xF0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 25: pack(T1), 29: pack(T2)})
                m.step(dec(mod, [98, 18, 53, 35, 126, 205]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAA, 0))
                m = machine(mod, k={1: 0xFF}, zmm={1: pack(OLD), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 117, 33, 126, 201]))
                self.assertEqual(m.zmm[1], model(T1, T1, OLD, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 126, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, 0xFF, 0))
            # index 15 -> second table[7]; index 0 -> old dest[0]
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, T2[7])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, OLD[0])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 126, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 126, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 126, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, 0xAA, 1))
if __name__ == "__main__": unittest.main()
