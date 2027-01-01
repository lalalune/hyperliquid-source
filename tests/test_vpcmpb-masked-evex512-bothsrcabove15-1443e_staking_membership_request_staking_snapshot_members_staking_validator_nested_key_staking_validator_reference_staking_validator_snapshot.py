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
A = [128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38, 75, 112, 149, 186, 223, 4, 41, 78, 115, 152, 189, 226, 7, 44, 81, 118, 155]
B = [7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 211, 8, 61, 114, 167, 220, 17, 70, 123, 176, 229, 26, 79, 132, 185, 238, 35, 88, 141, 194, 247, 44, 97, 150, 203, 0, 53, 106, 159, 212, 9, 62, 115, 168, 221, 18]
def sgn(v): return v - 256 if v & 0x80 else v
def model(a, b, old, mask, pred):
    mask &= (1 << 64) - 1
    out = old & ~mask & ((1 << 64) - 1)
    for lane in range(64):
        if mask >> lane & 1:
            x, y = sgn(a[lane]), sgn(b[lane])
            hit = [x == y, x < y, x <= y, False, x != y, x >= y, x > y, True][pred]
            if hit: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 117, 67, 63, 210, 0], 2, ('x', 18), 1091, 7), ([98, 179, 5, 71, 63, 192, 7], 0, ('x', 16), 2047, 7), ([98, 147, 125, 65, 63, 255, 4], 7, ('x', 31), 1057, 7), ([98, 147, 93, 70, 63, 237, 2], 5, ('x', 29), 1302, 7), ([98, 179, 53, 68, 63, 220, 5], 3, ('x', 20), 1644, 7), ([98, 179, 101, 66, 63, 206, 1], 1, ('x', 22), 1226, 7), ([98, 179, 29, 69, 63, 225, 6], 4, ('x', 17), 1845, 7), ([98, 179, 117, 71, 63, 241, 3], 6, ('x', 17), 1119, 7), ([98, 147, 109, 67, 63, 214, 0], 2, ('x', 30), 1155, 7), ([98, 179, 125, 65, 63, 192, 7], 0, ('x', 16), 1081, 7), ([98, 147, 5, 71, 63, 255, 2], 7, ('x', 31), 2007, 7), ([98, 147, 77, 67, 63, 219, 5], 3, ('x', 27), 1451, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpb", ("k", a), b, 8, cc, size))
                base = [98, 179, 117, 67, 63, 210, 0]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 51), (1, 243), (1, 163), (1, 187), (1, 183), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 195), (3, 3), (3, 35), (3, 99), (3, 64), (3, 83), (3, 75), (4, 62), (4, 61), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    raw = list([98, 179, 117, 67, 63, 210, 0]); raw[6] = pred
                    for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 281470681808895, 1199038364791120855039, 81985529216486895]:
                        for old in [0, 18446744073709551615, 12297829382473034410, 81985529216486895]:
                            m = machine(mod, k={3: mask, 2: old}, zmm={17: pack(A), 18: pack(B)})
                            m.step(dec(mod, raw))
                            self.assertEqual(m.k[2], model(A, B, old, mask, pred), (pred, hex(mask), hex(old)))
                m = machine(mod, k={7: (1 << 64) - 1, 0: 0xAAAAAAAAAAAAAAAA}, zmm={31: pack(A), 16: pack(B)})
                m.step(dec(mod, [98, 179, 5, 71, 63, 192, 7]))
                self.assertEqual(m.k[0], model(A, B, 0xAAAAAAAAAAAAAAAA, (1 << 64) - 1, 7))
                m = machine(mod, k={1: 0xFF00FF00FF00FF00, 7: 0x5555555555555555}, zmm={16: pack(A), 31: pack(B)})
                m.step(dec(mod, [98, 147, 125, 65, 63, 255, 4]))
                self.assertEqual(m.k[7], model(A, B, 0x5555555555555555, 0xFF00FF00FF00FF00, 4))
                m = machine(mod, k={4: 0xAAAAAAAAAAAAAAAA, 3: 0x0123456789ABCDEF}, zmm={25: pack(A), 20: pack(B)})
                m.step(dec(mod, [98, 179, 53, 68, 63, 220, 5]))
                self.assertEqual(m.k[3], model(A, B, 0x0123456789ABCDEF, 0xAAAAAAAAAAAAAAAA, 5))
                # writemask aliases kdest: mask read before write
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={22: pack(A), 27: pack(B)})
                m.step(dec(mod, [98, 147, 77, 67, 63, 219, 5]))
                self.assertEqual(m.k[3], model(A, B, 0xAAAAAAAAAAAAAAAA, 0xAAAAAAAAAAAAAAAA, 5))
    def test_anchors(self):
        for mod in MODULES:
            # signed: -128 < 127, 127 > -128, -1 < 0, 0 > -1, equal bytes
            a = [0x80, 0x7F, 0xFF, 0x00, 0x42] + [0] * 59
            b = [0x7F, 0x80, 0x00, 0xFF, 0x42] + [0] * 59
            for pred, want in [(0, 0b10000), (1, 0b00101), (2, 0b10101), (3, 0), (4, 0b01111), (5, 0b11010), (6, 0b01010), (7, 0b11111)]:
                raw = list([98, 179, 117, 67, 63, 210, 0]); raw[6] = pred
                m = machine(mod, k={3: 0b11111, 2: (1 << 64) - 1}, zmm={17: pack(a), 18: pack(b)})
                m.step(dec(mod, raw))
                self.assertEqual(m.k[2] & 0b11111, want, pred)
                self.assertEqual(m.k[2] >> 5, (1 << 59) - 1, pred)
            m = machine(mod, k={3: 0, 2: 0x0123456789ABCDEF}, zmm={17: pack(A), 18: pack(B)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 0]))
            self.assertEqual(m.k[2], 0x0123456789ABCDEF)
if __name__ == "__main__": unittest.main()
