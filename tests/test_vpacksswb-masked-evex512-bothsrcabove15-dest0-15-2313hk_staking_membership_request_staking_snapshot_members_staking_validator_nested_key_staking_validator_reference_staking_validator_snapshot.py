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
W1 = [300, -300, 127, -128, 128, -129, 0, -1, -2000, -1003, -6, 991, 1988, -1016, -19, 978, 1975, -1029, -32, 965, 1962, -1042, -45, 952, 1949, -1055, -58, 939, 1936, -1068, -71, 926]
W2 = [-200, 200, 64, -64, 1000, -1000, 1, -2, 2000, 1387, 774, 161, -452, -1065, -1678, 1710, 1097, 484, -129, -742, -1355, -1968, 1420, 807, 194, -419, -1032, -1645, 1743, 1130, 517, -96]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def sat(w): return max(-128, min(127, w)) & 0xFF
def model(w1, w2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(sat(w1[lane] if lane < 32 else w2[lane - 32]))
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
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 98), (4, 100), (4, 103), (4, 107), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 255, 18374966859414961920, 81985529216486895, 18446744069414584320, 4294967295]:
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
                    m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
                    self.assertEqual(m.zmm[2], model(W1, W2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(W1, W2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
                    m.step(dec(mod, [98, 177, 117, 194, 99, 210]))
                    self.assertEqual(m.zmm[2], model(W1, W2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={31: packw(W1)})
                m.step(dec(mod, [98, 17, 5, 199, 99, 255]))
                self.assertEqual(m.zmm[15], model(W1, W1, OLD, (1<<64)-1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: packw(W2)})
                m.step(dec(mod, [98, 177, 125, 65, 99, 192]))
                self.assertEqual(m.zmm[0], model(W2, W2, [0] * 64, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: packw(W1), 20: packw(W2)})
                m.step(dec(mod, [98, 49, 21, 67, 99, 204]))
                self.assertEqual(m.zmm[9], model(W1, W2, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<64)-1}, zmm={20: packw(W1), 29: packw(W2)})
                m.step(dec(mod, [98, 17, 93, 197, 99, 197]))
                self.assertEqual(m.zmm[8], model(W1, W2, OLD, (1<<64)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, OLD[2])
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 24) & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 32) & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 40) & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 256) & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 264) & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, sat(W2[31]))
            self.assertEqual(m.zmm[2], model(W1, W2, OLD, (1<<64)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210])); self.assertEqual(m.zmm[2], packb(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 194, 99, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<63}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, sat(W2[31]))
            self.assertEqual(m.zmm[2] & ((1<<504)-1), packb(OLD) & ((1<<504)-1))
            m = machine(mod, k={2: 0xFFFFFFFF00000000}, zmm={2: packb(OLD), 17: packw(W1), 18: packw(W2)})
            m.step(dec(mod, [98, 177, 117, 66, 99, 210]))
            self.assertEqual(m.zmm[2] & ((1<<256)-1), packb(OLD) & ((1<<256)-1))
            self.assertEqual(m.zmm[2] >> 256, model(W1, W2, OLD, (1<<64)-1, 0) >> 256)
if __name__ == "__main__": unittest.main()
