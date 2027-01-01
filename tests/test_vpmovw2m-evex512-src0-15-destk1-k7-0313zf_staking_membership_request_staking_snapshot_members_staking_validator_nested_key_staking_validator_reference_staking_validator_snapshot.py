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
    for lane in range(32):
        if src >> (16 * lane + 15) & 1: out |= 1 << lane
    return out
def src_for(mask, hi=0x8000, lo=0x7FFF):
    out = 0
    for lane in range(32):
        out |= (hi if mask >> lane & 1 else lo) << (16 * lane)
    return out
OLDK = (1 << 64) - 1
class Src0To15DestK1To7(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, kk, src in [([98, 242, 254, 72, 41, 200], 1, 0), ([98, 242, 254, 72, 41, 211], 2, 3), ([98, 242, 254, 72, 41, 255], 7, 7), ([98, 210, 254, 72, 41, 200], 1, 8), ([98, 210, 254, 72, 41, 236], 5, 12), ([98, 210, 254, 72, 41, 255], 7, 15), ([98, 210, 254, 72, 41, 218], 3, 10), ([98, 242, 254, 72, 41, 229], 4, 5), ([98, 210, 254, 72, 41, 241], 6, 9), ([98, 210, 254, 72, 41, 214], 2, 14), ([98, 242, 254, 72, 41, 246], 6, 6), ([98, 210, 254, 72, 41, 219], 3, 11)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovw2m", ("k", kk), ("x", src), 4, kk, 6))
                base = [98, 242, 254, 72, 41, 211]
                bad = []
                for idx, val in [(1, 114), (1, 178), (1, 226), (1, 243), (1, 241), (1, 240), (1, 250), (1, 146), (2, 126), (2, 253), (2, 252), (2, 255), (2, 250), (2, 238), (3, 200), (3, 8), (3, 40), (3, 104), (3, 88), (3, 64), (3, 73), (3, 79), (4, 40), (4, 57), (4, 0), (4, 255), (5, 195), (5, 83), (5, 19), (5, 147)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 32) - 1, 0xAAAAAAAA, 0x55555555, 1, 1 << 31, 0x89ABCDEF, 0xF0F0F0F0, 0xFF00FF00]:
                    for hi, lo in [(0x8000, 0x7FFF), (0xFFFF, 0x0000)]:
                        src = src_for(mask, hi, lo)
                        m = machine(mod, k={2: OLDK}, zmm={3: src})
                        m.step(dec(mod, [98, 242, 254, 72, 41, 211]))
                        self.assertEqual(m.k[2], model(src), hex(mask))
                        self.assertEqual(m.k[2], mask, hex(mask))
                m = machine(mod, k={7: OLDK}, zmm={15: src_for(0x80000001)})
                m.step(dec(mod, [98, 210, 254, 72, 41, 255]))
                self.assertEqual(m.k[7], 0x80000001)
                m = machine(mod, k={1: OLDK}, zmm={8: src_for(0xFF)})
                m.step(dec(mod, [98, 210, 254, 72, 41, 200]))
                self.assertEqual(m.k[1], 0xFF)
                m = machine(mod, k={3: OLDK}, zmm={10: src_for(0x89ABCDEF)})
                m.step(dec(mod, [98, 210, 254, 72, 41, 218]))
                self.assertEqual(m.k[3], 0x89ABCDEF)
                m = machine(mod, k={5: OLDK}, zmm={12: (1 << 512) - 1})
                m.step(dec(mod, [98, 210, 254, 72, 41, 236]))
                self.assertEqual(m.k[5], (1 << 32) - 1)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: OLDK}, zmm={3: 0})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: OLDK}, zmm={3: (1 << 512) - 1})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], (1 << 32) - 1)
            m = machine(mod, k={2: OLDK}, zmm={3: 0x8000})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 1)
            m = machine(mod, k={2: OLDK}, zmm={3: 0x8000 << 496})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 1 << 31)
            m = machine(mod, k={2: OLDK}, zmm={3: 0xFFFF | (0xFFFF << 32)})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 0b101)
            m = machine(mod, k={2: OLDK}, zmm={3: src_for(0, 0x8000, 0x7FFF)})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 0)
            # only the word MSB counts: 0x7FFF in lane 0, 0x8000 in lane 1
            m = machine(mod, k={2: OLDK}, zmm={3: 0x7FFF | (0x8000 << 16)})
            m.step(dec(mod, [98, 242, 254, 72, 41, 211])); self.assertEqual(m.k[2], 0b10)
if __name__ == "__main__": unittest.main()
