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
def model(a_vals, b_vals):
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        if a & b != 0: result |= 1 << i
    return result
A = [0xAAAAAAAA, 0xF0F0F0F0, 0, 0x12345678, 0xFFFFFFFF, 1, 0x80000000, 0x0F0F0F0F,
     0x55555555, 0xDEADBEEF, 0x0000FFFF, 0xFFFF0000, 2, 0x40000000, 0x11111111, 0xFF00FF00]
B = [0x55555555, 0x0F0F0F0F, 0xFFFFFFFF, 0x12345678, 0, 1, 0x7FFFFFFF, 0xF0F0F0F0,
     0x55555555, 0x0000FFFF, 0xFFFF0000, 0x0000FFFF, 1, 0x40000000, 0x22222222, 0x00FF00FF]
class Evex512RegSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 64, 39, 210], 2, ('x', 18), 17, 6), ([98, 146, 5, 64, 39, 255], 7, ('x', 31), 31, 6), ([98, 178, 125, 64, 39, 192], 0, ('x', 16), 16, 6), ([98, 146, 53, 64, 39, 222], 3, ('x', 30), 25, 6), ([98, 242, 93, 64, 39, 205], 1, ('x', 5), 20, 6), ([98, 210, 29, 64, 39, 233], 5, ('x', 9), 28, 6), ([98, 146, 101, 64, 39, 224], 4, ('x', 24), 19, 6), ([98, 242, 13, 64, 39, 240], 6, ('x', 0), 30, 6), ([98, 178, 61, 64, 39, 209], 2, ('x', 17), 24, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmd", ("k", a), b, 16, cc, size))
                base = [98, 178, 117, 64, 39, 210]
                bad = []
                for idx, val in [(1, 50), (1, 162), (1, 186), (1, 182), (1, 176), (1, 177), (1, 179), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 0), (3, 32), (3, 96), (3, 192), (3, 80), (3, 72), (3, 65), (3, 71), (4, 38), (4, 40), (4, 37), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # k2, zmm17, zmm18; dest preset all-ones, other k zero:
                # no writemask, upper dest bits zeroed
                m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: pack(A), 18: pack(B)})
                m.step(dec(mod, [98, 178, 117, 64, 39, 210]))
                self.assertEqual(m.k[2], model(A, B))
                # swapped sources give same AND result
                m = machine(mod, zmm={17: pack(B), 18: pack(A)})
                m.step(dec(mod, [98, 178, 117, 64, 39, 210]))
                self.assertEqual(m.k[2], model(A, B))
                # endpoints k7/zmm31/zmm31, k0/zmm16/zmm16, k3/zmm25/zmm30
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: pack(A)})
                m.step(dec(mod, [98, 146, 5, 64, 39, 255]))
                self.assertEqual(m.k[7], model(A, A))
                m = machine(mod, zmm={16: pack(A)})
                m.step(dec(mod, [98, 178, 125, 64, 39, 192]))
                self.assertEqual(m.k[0], model(A, A))
                m = machine(mod, zmm={25: pack(A), 30: pack(B)})
                m.step(dec(mod, [98, 146, 53, 64, 39, 222]))
                self.assertEqual(m.k[3], model(A, B))
    def test_anchors(self):
        for mod in MODULES:
            # all dwords AND-nonzero: k = 0xFFFF; none: k = 0
            m = machine(mod, zmm={17: pack([0xFFFFFFFF] * 16), 18: pack([1] * 16)})
            m.step(dec(mod, [98, 178, 117, 64, 39, 210])); self.assertEqual(m.k[2], 0xFFFF)
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack([0xAAAAAAAA] * 16), 18: pack([0x55555555] * 16)})
            m.step(dec(mod, [98, 178, 117, 64, 39, 210])); self.assertEqual(m.k[2], 0)
            # lone top dword 15 sets only k bit 15; lone dword 0 only bit 0
            a = [0] * 16; a[15] = 0x80000000
            m = machine(mod, zmm={17: pack(a), 18: pack([0xFFFFFFFF] * 16)})
            m.step(dec(mod, [98, 178, 117, 64, 39, 210])); self.assertEqual(m.k[2], 1 << 15)
            a = [0] * 16; a[0] = 1
            m = machine(mod, zmm={17: pack(a), 18: pack([0xFFFFFFFF] * 16)})
            m.step(dec(mod, [98, 178, 117, 64, 39, 210])); self.assertEqual(m.k[2], 1)
if __name__ == "__main__": unittest.main()
