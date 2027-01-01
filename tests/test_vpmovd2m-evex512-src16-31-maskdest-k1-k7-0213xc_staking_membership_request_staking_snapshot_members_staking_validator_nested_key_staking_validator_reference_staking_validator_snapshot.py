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
def vec(mask):
    out = 0
    for lane in range(16):
        dword = (0x80000000 | lane) if (mask >> lane) & 1 else (0x7FFFFFFF - lane)
        out |= dword << (32 * lane)
    return out
class Src16To31MaskDestK1K7(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, kk, src in [([98, 178, 126, 72, 57, 210], 2, 18), ([98, 146, 126, 72, 57, 255], 7, 31), ([98, 178, 126, 72, 57, 200], 1, 16), ([98, 146, 126, 72, 57, 217], 3, 25), ([98, 146, 126, 72, 57, 232], 5, 24), ([98, 178, 126, 72, 57, 247], 6, 23), ([98, 178, 126, 72, 57, 228], 4, 20), ([98, 146, 126, 72, 57, 212], 2, 28), ([98, 178, 126, 72, 57, 201], 1, 17), ([98, 178, 126, 72, 57, 253], 7, 21), ([98, 146, 126, 72, 57, 218], 3, 26), ([98, 146, 126, 72, 57, 246], 6, 30)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovd2m", ("k", kk), ("x", src), 4, kk, 6))
                base = [98, 178, 126, 72, 57, 210]
                bad = []
                for idx, val in [(1, 242), (1, 114), (1, 50), (1, 162), (1, 179), (1, 177), (1, 182), (2, 254), (2, 118), (2, 125), (2, 124), (2, 127), (2, 122), (3, 200), (3, 40), (3, 8), (3, 104), (3, 88), (3, 64), (3, 73), (3, 79), (4, 56), (4, 40), (4, 0), (4, 255), (5, 194), (5, 82), (5, 18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 16) - 1, 0xAAAA, 0x5555, 1, 1 << 15, 0xABCD, 0xF0F0, 0xFF00, 0x1234]:
                    m = machine(mod, k={2: (1 << 64) - 1}, zmm={18: vec(mask)})
                    m.step(dec(mod, [98, 178, 126, 72, 57, 210]))
                    self.assertEqual(m.k[2], mask, hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: vec(0x8001)})
                m.step(dec(mod, [98, 146, 126, 72, 57, 255])); self.assertEqual(m.k[7], 0x8001)
                m = machine(mod, k={1: 0}, zmm={16: vec(0xFF)})
                m.step(dec(mod, [98, 178, 126, 72, 57, 200])); self.assertEqual(m.k[1], 0xFF)
                m = machine(mod, k={3: 0}, zmm={25: vec(0xABCD)})
                m.step(dec(mod, [98, 146, 126, 72, 57, 217])); self.assertEqual(m.k[3], 0xABCD)
                m = machine(mod, k={5: 0}, zmm={24: vec((1 << 16) - 1)})
                m.step(dec(mod, [98, 146, 126, 72, 57, 232])); self.assertEqual(m.k[5], (1 << 16) - 1)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={18: vec(0)})
            m.step(dec(mod, [98, 178, 126, 72, 57, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0}, zmm={18: vec((1 << 16) - 1)})
            m.step(dec(mod, [98, 178, 126, 72, 57, 210])); self.assertEqual(m.k[2], (1 << 16) - 1)
            m = machine(mod, k={2: 0}, zmm={18: 0x80000000})
            m.step(dec(mod, [98, 178, 126, 72, 57, 210])); self.assertEqual(m.k[2], 1)
            m = machine(mod, k={2: 0}, zmm={18: 0x80000000 << 480})
            m.step(dec(mod, [98, 178, 126, 72, 57, 210])); self.assertEqual(m.k[2], 1 << 15)
            m = machine(mod, k={2: 0}, zmm={18: 0x7FFFFFFF | (0x80000000 << 64)})
            m.step(dec(mod, [98, 178, 126, 72, 57, 210])); self.assertEqual(m.k[2], 0b100)
if __name__ == "__main__": unittest.main()
