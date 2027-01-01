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
OLD = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79]
S1 = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
S2 = [64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127]
def model(s1, s2, old, mask, z):
    out = [0] * 64
    for lane128 in range(4):
        for i in range(8):
            for half, src in enumerate((s1, s2)):
                p = lane128 * 16 + 2 * i + half
                if mask >> p & 1: out[p] = src[lane128 * 16 + i]
                elif z: out[p] = 0
                else: out[p] = old[p]
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 96, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 96, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 96, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 96, 192], 0, ('x', 16), 257, 6), ([98, 17, 21, 67, 96, 206], 9, ('x', 30), 467, 6), ([98, 17, 93, 197, 96, 192], 8, ('x', 24), 333, 6), ([98, 177, 101, 70, 96, 255], 7, ('x', 23), 310, 6), ([98, 145, 85, 68, 96, 219], 3, ('x', 27), 340, 6), ([98, 17, 77, 66, 96, 226], 12, ('x', 26), 354, 6), ([98, 145, 117, 65, 96, 201], 1, ('x', 25), 273, 6), ([98, 177, 61, 65, 96, 233], 5, ('x', 17), 385, 6), ([98, 49, 5, 71, 96, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpcklbw", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 96, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 161), (1, 241), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 97), (4, 98), (4, 108), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 11068046444225730969, 3689348814741910323, 1199038364791120855039, 7378697629483820646]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 117, 66, 96, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 117, 194, 96, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: pack(OLD), 31: pack(S1)})
                m.step(dec(mod, [98, 17, 5, 199, 96, 255]))
                self.assertEqual(m.zmm[15], model(S1, S1, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0xAAAAAAAAAAAAAAAA}, zmm={0: pack(OLD), 16: pack(S1)})
                m.step(dec(mod, [98, 177, 125, 65, 96, 192]))
                self.assertEqual(m.zmm[0], model(S1, S1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 29: pack(S1), 30: pack(S2)})
                m.step(dec(mod, [98, 17, 21, 67, 96, 206]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={8: pack(OLD), 20: pack(S1), 24: pack(S2)})
                m.step(dec(mod, [98, 17, 93, 197, 96, 192]))
                self.assertEqual(m.zmm[8], model(S1, S2, OLD, (1 << 64) - 1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 66, 96, 210]))
            self.assertEqual(m.zmm[2], model(S1, S2, OLD, (1 << 64) - 1, 0))
            def byte_at(n): return (m.zmm[2] >> (8 * n)) & 0xFF
            self.assertEqual(byte_at(0), S1[0])
            self.assertEqual(byte_at(1), S2[0])
            self.assertEqual(byte_at(14), S1[7])
            self.assertEqual(byte_at(15), S2[7])
            self.assertEqual(byte_at(16), S1[16])
            self.assertEqual(byte_at(17), S2[16])
            self.assertEqual(byte_at(30), S1[23])
            self.assertEqual(byte_at(32), S1[32])
            self.assertEqual(byte_at(48), S1[48])
            self.assertEqual(byte_at(63), S2[55])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 66, 96, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 194, 96, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 117, 194, 96, 210]))
            self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0xAAAAAAAAAAAAAAAA, 1))
if __name__ == "__main__": unittest.main()
