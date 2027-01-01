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
def model(src):
    out = 0
    for lane in range(64):
        if src >> (8 * lane + 7) & 1: out |= 1 << lane
    return out
def src_for(mask, hi=0x80, lo=0x7F):
    out = 0
    for lane in range(64):
        out |= (hi if mask >> lane & 1 else lo) << (8 * lane)
    return out
OLDK = (1 << 64) - 1
class Src16To31DestK1To7(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, kk, src in [([98, 178, 126, 72, 41, 210], 2, 18), ([98, 146, 126, 72, 41, 255], 7, 31), ([98, 178, 126, 72, 41, 200], 1, 16), ([98, 146, 126, 72, 41, 217], 3, 25), ([98, 146, 126, 72, 41, 232], 5, 24), ([98, 178, 126, 72, 41, 247], 6, 23), ([98, 178, 126, 72, 41, 227], 4, 19), ([98, 146, 126, 72, 41, 212], 2, 28), ([98, 178, 126, 72, 41, 201], 1, 17), ([98, 178, 126, 72, 41, 253], 7, 21), ([98, 146, 126, 72, 41, 218], 3, 26), ([98, 146, 126, 72, 41, 246], 6, 30)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovb2m", ("k", kk), ("x", src), 8, kk, 6))
                base = [98, 178, 126, 72, 41, 210]
                bad = []
                for idx, val in [(1, 242), (1, 114), (1, 162), (1, 50), (1, 177), (1, 179), (1, 176), (1, 186), (2, 254), (2, 118), (2, 125), (2, 124), (2, 127), (2, 122), (3, 200), (3, 40), (3, 8), (3, 104), (3, 88), (3, 64), (3, 73), (3, 79), (4, 40), (4, 42), (4, 0), (4, 255), (5, 194), (5, 82), (5, 18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 1, 1 << 63, 0x0123456789ABCDEF, 0xF0F0F0F0F0F0F0F0, 0xFF00FF00FF00FF00]:
                    for hi, lo in [(0x80, 0x7F), (0xFF, 0x00)]:
                        src = src_for(mask, hi, lo)
                        m = machine(mod, k={2: OLDK}, zmm={18: src})
                        m.step(dec(mod, [98, 178, 126, 72, 41, 210]))
                        self.assertEqual(m.k[2], model(src), hex(mask))
                        self.assertEqual(m.k[2], mask, hex(mask))
                m = machine(mod, k={7: OLDK}, zmm={31: src_for(0x8000000000000001)})
                m.step(dec(mod, [98, 146, 126, 72, 41, 255]))
                self.assertEqual(m.k[7], 0x8000000000000001)
                m = machine(mod, k={1: OLDK}, zmm={16: src_for(0xFF)})
                m.step(dec(mod, [98, 178, 126, 72, 41, 200]))
                self.assertEqual(m.k[1], 0xFF)
                m = machine(mod, k={3: OLDK}, zmm={25: src_for(0x0123456789ABCDEF)})
                m.step(dec(mod, [98, 146, 126, 72, 41, 217]))
                self.assertEqual(m.k[3], 0x0123456789ABCDEF)
                m = machine(mod, k={5: 0}, zmm={24: (1 << 512) - 1})
                m.step(dec(mod, [98, 146, 126, 72, 41, 232]))
                self.assertEqual(m.k[5], (1 << 64) - 1)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: OLDK}, zmm={18: 0})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0}, zmm={18: (1 << 512) - 1})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], (1 << 64) - 1)
            m = machine(mod, k={2: OLDK}, zmm={18: 0x80})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], 1)
            m = machine(mod, k={2: OLDK}, zmm={18: 0x80 << 504})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], 1 << 63)
            m = machine(mod, k={2: OLDK}, zmm={18: 0xFF | (0xFF << 16)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], 0b101)
            m = machine(mod, k={2: OLDK}, zmm={18: src_for(0, 0x80, 0x7F)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 210])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
