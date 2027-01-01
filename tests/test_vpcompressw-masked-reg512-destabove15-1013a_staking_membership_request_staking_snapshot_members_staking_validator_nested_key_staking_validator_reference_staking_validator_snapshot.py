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
S1 = [9029, 12884, 16739, 20594, 24449, 28304, 32159, 36014, 39869, 43724, 47579, 51434, 55289, 59144, 62999, 1318, 5173, 9028, 12883, 16738, 20593, 24448, 28303, 32158, 36013, 39868, 43723, 47578, 51433, 55288, 59143, 62998]
S2 = [4660, 9029, 13398, 17767, 22136, 26505, 30874, 35243, 39612, 43981, 48350, 52719, 57088, 61457, 290, 4659, 9028, 13397, 17766, 22135, 26504, 30873, 35242, 39611, 43980, 48349, 52718, 57087, 61456, 289, 4658, 9027]
OLD = [40960, 41217, 41474, 41731, 41988, 42245, 42502, 42759, 43016, 43273, 43530, 43787, 44044, 44301, 44558, 44815, 45072, 45329, 45586, 45843, 46100, 46357, 46614, 46871, 47128, 47385, 47642, 47899, 48156, 48413, 48670, 48927]
def model(src, old, mask, z):
    packed = [src[i] for i in range(32) if mask >> i & 1]
    out = packed + [0 if z else old[j] for j in range(len(packed), 32)]
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 253, 74, 99, 225], 17, ('x', 4), 2, 6), ([98, 178, 253, 202, 99, 225], 17, ('x', 4), 10, 6), ([98, 130, 253, 207, 99, 231], 31, ('x', 20), 15, 6), ([98, 178, 253, 73, 99, 192], 16, ('x', 0), 1, 6), ([98, 34, 253, 74, 99, 249], 17, ('x', 31), 2, 6), ([98, 130, 253, 75, 99, 192], 24, ('x', 16), 3, 6), ([98, 18, 253, 205, 99, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 99, 204], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 99, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 99, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressw", ("x", a), b, 64, cc, size))
                base = [98, 178, 253, 74, 99, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 98), (4, 100), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 252645135, 2147483649, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 253, 74, 99, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 253, 202, 99, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 253, 74, 99, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 18, 253, 205, 99, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 130, 253, 207, 99, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0f0f0, 1))
    def test_anchors(self):
        # mask bits 1,3,6 select source words 1,3,6 into dest 0,1,2;
        # merging keeps old dest words 3..31, zeroing clears them.
        src = [10, 20, 30, 40, 50, 60, 70] + [0] * 25
        for mod in MODULES:
            m = machine(mod, k={2: 0b1001010}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 253, 74, 99, 225]))
            self.assertEqual(m.zmm[17], pack([20, 40, 70] + OLD[3:]))
            m = machine(mod, k={2: 0b1001010}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 253, 202, 99, 225]))
            self.assertEqual(m.zmm[17], pack([20, 40, 70] + [0] * 29))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 253, 74, 99, 225]))
            self.assertEqual(m.zmm[17], pack(OLD))
if __name__ == "__main__": unittest.main()
