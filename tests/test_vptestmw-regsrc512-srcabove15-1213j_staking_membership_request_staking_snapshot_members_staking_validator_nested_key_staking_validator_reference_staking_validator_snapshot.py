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
A = [65535, 0, 21845, 43690, 32768, 1, 4660, 61680, 65535, 0, 21845, 43690, 32768, 1, 4660, 61680, 65535, 0, 21845, 43690, 32768, 1, 4660, 61680, 65535, 0, 21845, 43690, 32768, 1, 4660, 61680]
B = [1, 65535, 43690, 43690, 32767, 32768, 4660, 3855, 1, 65535, 43690, 43690, 32767, 32768, 4660, 3855, 1, 65535, 43690, 43690, 32767, 32768, 4660, 3855, 1, 65535, 43690, 43690, 32767, 32768, 4660, 3855]
OLDK = (1 << 64) - 1
def model(a, b):
    return sum((1 if (x & y) else 0) << i for i, (x, y) in enumerate(zip(a, b)))
class RegSrc512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 229, 72, 38, 209], 2, 17, 3, 6), ([98, 146, 133, 64, 38, 255], 7, 31, 31, 6), ([98, 178, 253, 72, 38, 192], 0, 16, 0, 6), ([98, 146, 181, 72, 38, 233], 5, 25, 9, 6), ([98, 178, 253, 64, 38, 204], 1, 20, 16, 6), ([98, 146, 189, 64, 38, 216], 3, 24, 24, 6), ([98, 146, 133, 72, 38, 246], 6, 30, 15, 6), ([98, 178, 189, 72, 38, 226], 4, 18, 8, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmw", ("k", a), ("x", b), 64, cc, size))
                base = [98, 178, 229, 72, 38, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 50), (1, 162), (1, 186), (1, 182), (2, 101), (2, 225), (2, 228), (2, 230), (2, 231), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 73), (3, 79), (4, 37), (4, 39), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: OLDK}, zmm={3: packw(A), 17: packw(B)})
                m.step(dec(mod, [98, 178, 229, 72, 38, 209]))
                self.assertEqual(m.k[2], model(A, B))
                m = machine(mod, k={7: OLDK}, zmm={31: packw(A)})
                m.step(dec(mod, [98, 146, 133, 64, 38, 255]))
                self.assertEqual(m.k[7], model(A, A))
                m = machine(mod, k={0: OLDK}, zmm={0: packw(A), 16: 0})
                m.step(dec(mod, [98, 178, 253, 72, 38, 192]))
                self.assertEqual(m.k[0], 0)
                m = machine(mod, k={1: OLDK}, zmm={16: packw(B), 20: packw(A)})
                m.step(dec(mod, [98, 178, 253, 64, 38, 204]))
                self.assertEqual(m.k[1], model(B, A))
                m = machine(mod, k={5: OLDK}, zmm={9: packw(B), 25: packw(B)})
                m.step(dec(mod, [98, 146, 181, 72, 38, 233]))
                self.assertEqual(m.k[5], model(B, B))
    def test_anchors(self):
        for mod in MODULES:
            # disjoint bits in every word: AND is zero everywhere
            m = machine(mod, k={2: OLDK}, zmm={3: packw([0x5555] * 32), 17: packw([0xAAAA] * 32)})
            m.step(dec(mod, [98, 178, 229, 72, 38, 209]))
            self.assertEqual(m.k[2], 0)
            # one overlapping bit per word sets all 32 mask bits, rest zeroed
            m = machine(mod, k={2: OLDK}, zmm={3: packw([0x8000] * 32), 17: packw([0xFFFF] * 32)})
            m.step(dec(mod, [98, 178, 229, 72, 38, 209]))
            self.assertEqual(m.k[2], (1 << 32) - 1)
            # lone top word overlap sets only bit 31
            m = machine(mod, k={2: OLDK}, zmm={3: packw([0] * 31 + [1]), 17: packw([0xFFFF] * 32)})
            m.step(dec(mod, [98, 178, 229, 72, 38, 209]))
            self.assertEqual(m.k[2], 1 << 31)
            # zero word in either source clears that lane only
            m = machine(mod, k={2: OLDK}, zmm={3: packw([0xFFFF] * 32), 17: packw([0] + [0xFFFF] * 31)})
            m.step(dec(mod, [98, 178, 229, 72, 38, 209]))
            self.assertEqual(m.k[2], ((1 << 32) - 1) & ~1)
if __name__ == "__main__": unittest.main()
