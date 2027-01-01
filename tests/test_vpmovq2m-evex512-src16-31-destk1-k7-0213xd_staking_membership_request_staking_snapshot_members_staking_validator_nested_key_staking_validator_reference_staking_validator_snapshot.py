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
    for lane in range(8):
        if src >> (64 * lane + 63) & 1: out |= 1 << lane
    return out
def src_for(mask, filler=0):
    out = filler
    for lane in range(8):
        if mask >> lane & 1: out |= 1 << (64 * lane + 63)
    return out
OLDK = (1 << 64) - 1
class Src16To31DestK1To7(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, kk, src in [([98, 178, 254, 72, 57, 210], 2, 18), ([98, 146, 254, 72, 57, 255], 7, 31), ([98, 178, 254, 72, 57, 200], 1, 16), ([98, 146, 254, 72, 57, 217], 3, 25), ([98, 146, 254, 72, 57, 232], 5, 24), ([98, 178, 254, 72, 57, 247], 6, 23), ([98, 178, 254, 72, 57, 227], 4, 19), ([98, 146, 254, 72, 57, 212], 2, 28), ([98, 178, 254, 72, 57, 201], 1, 17), ([98, 178, 254, 72, 57, 253], 7, 21), ([98, 146, 254, 72, 57, 218], 3, 26), ([98, 146, 254, 72, 57, 246], 6, 30)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovq2m", ("k", kk), ("x", src), 8, kk, 6))
                base = [98, 178, 254, 72, 57, 210]
                bad = []
                for idx, val in [(1, 50), (1, 242), (1, 162), (1, 176), (1, 177), (1, 179), (1, 186), (1, 182), (2, 126), (2, 238), (2, 246), (2, 250), (2, 252), (2, 253), (2, 255), (3, 200), (3, 40), (3, 8), (3, 104), (3, 88), (3, 64), (3, 73), (3, 79), (4, 56), (4, 55), (4, 40), (4, 0), (4, 255), (5, 194), (5, 82), (5, 18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 1, 1 << 7, 0xA5, 0xF0, 0x0F, 0x81]:
                    for filler in [0, (1 << 512) - 1 ^ src_for(0xFF), 0x0123456789ABCDEF]:
                        src = src_for(mask, filler & ~src_for(0xFF))
                        m = machine(mod, k={2: OLDK}, zmm={18: src})
                        m.step(dec(mod, [98, 178, 254, 72, 57, 210]))
                        self.assertEqual(m.k[2], model(src), hex(mask))
                        self.assertEqual(m.k[2], mask)
                m = machine(mod, k={7: OLDK}, zmm={31: src_for(0x81)})
                m.step(dec(mod, [98, 146, 254, 72, 57, 255])); self.assertEqual(m.k[7], 0x81)
                m = machine(mod, k={1: OLDK}, zmm={16: (1 << 512) - 1})
                m.step(dec(mod, [98, 178, 254, 72, 57, 200])); self.assertEqual(m.k[1], 0xFF)
                m = machine(mod, k={3: OLDK}, zmm={25: src_for(0xA5)})
                m.step(dec(mod, [98, 146, 254, 72, 57, 217])); self.assertEqual(m.k[3], 0xA5)
                m = machine(mod, k={5: OLDK}, zmm={24: 0})
                m.step(dec(mod, [98, 146, 254, 72, 57, 232])); self.assertEqual(m.k[5], 0)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: OLDK}, zmm={18: 0})
            m.step(dec(mod, [98, 178, 254, 72, 57, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: OLDK}, zmm={18: (1 << 512) - 1})
            m.step(dec(mod, [98, 178, 254, 72, 57, 210])); self.assertEqual(m.k[2], 0xFF)
            m = machine(mod, k={2: OLDK}, zmm={18: 1 << 63})
            m.step(dec(mod, [98, 178, 254, 72, 57, 210])); self.assertEqual(m.k[2], 1)
            m = machine(mod, k={2: OLDK}, zmm={18: 1 << (64 * 7 + 63)})
            m.step(dec(mod, [98, 178, 254, 72, 57, 210])); self.assertEqual(m.k[2], 1 << 7)
            m = machine(mod, k={2: OLDK}, zmm={18: (1 << 62) | (1 << (64 + 62))})
            m.step(dec(mod, [98, 178, 254, 72, 57, 210])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
