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
def model(mask):
    out = 0
    for i in range(16):
        if mask >> i & 1: out |= 0xFFFFFFFF << (32 * i)
    return out
class MaskReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 72, 56, 202], 17, ('k', 2), 0, 6), ([98, 98, 126, 72, 56, 255], 31, ('k', 7), 0, 6), ([98, 226, 126, 72, 56, 192], 16, ('k', 0), 0, 6), ([98, 98, 126, 72, 56, 205], 25, ('k', 5), 0, 6), ([98, 98, 126, 72, 56, 193], 24, ('k', 1), 0, 6), ([98, 226, 126, 72, 56, 230], 20, ('k', 6), 0, 6), ([98, 98, 126, 72, 56, 244], 30, ('k', 4), 0, 6), ([98, 98, 126, 72, 56, 227], 28, ('k', 3), 0, 6), ([98, 226, 126, 72, 56, 218], 19, ('k', 2), 0, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovm2d", ("x", a), b, 16, cc, size))
                base = [98, 226, 126, 72, 56, 202]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 234), (1, 230), (1, 162), (1, 194), (2, 254), (2, 122), (2, 118), (2, 124), (2, 125), (2, 127), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 64), (3, 73), (3, 79), (4, 55), (4, 57), (4, 40), (4, 0), (4, 255), (5, 10), (5, 74), (5, 138)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 61680, 131071, 5, 65280, 256]:
                    m = machine(mod, k={2: mask}, zmm={17: (1 << 512) - 1})
                    m.step(dec(mod, [98, 226, 126, 72, 56, 202]))
                    self.assertEqual(m.zmm[17], model(mask), hex(mask))
                    self.assertEqual(m.xmm[17], model(mask) & ((1 << 128) - 1), hex(mask))
                m = machine(mod, k={7: 0xbeef}, zmm={31: (1 << 512) - 1})
                m.step(dec(mod, [98, 98, 126, 72, 56, 255]))
                self.assertEqual(m.zmm[31], model(0xbeef))
                m = machine(mod, k={0: 0xcdef}, zmm={16: (1 << 512) - 1})
                m.step(dec(mod, [98, 226, 126, 72, 56, 192]))
                self.assertEqual(m.zmm[16], model(0xcdef))
                m = machine(mod, k={5: 0x8001}, zmm={25: (1 << 512) - 1})
                m.step(dec(mod, [98, 98, 126, 72, 56, 205]))
                self.assertEqual(m.zmm[25], model(0x8001))
    def test_anchors(self):
        for mod in MODULES:
            # all k bits set: every dest dword all-ones; none: all zero
            m = machine(mod, k={2: (1 << 16) - 1})
            m.step(dec(mod, [98, 226, 126, 72, 56, 202]))
            self.assertEqual(m.zmm[17], (1 << 512) - 1)
            m = machine(mod, k={2: 0}, zmm={17: (1 << 512) - 1})
            m.step(dec(mod, [98, 226, 126, 72, 56, 202]))
            self.assertEqual(m.zmm[17], 0)
            # lone top k bit 15 sets only dest dword 15
            m = machine(mod, k={2: 1 << 15})
            m.step(dec(mod, [98, 226, 126, 72, 56, 202]))
            self.assertEqual(m.zmm[17], 0xFFFFFFFF << (32 * 15))
            # lone k bit 0 sets only dest dword 0; bits above 15 ignored
            m = machine(mod, k={2: 1 | (1 << 16) | (1 << 100)})
            m.step(dec(mod, [98, 226, 126, 72, 56, 202]))
            self.assertEqual(m.zmm[17], 0xFFFFFFFF)
if __name__ == "__main__": unittest.main()
