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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
S1 = [0, 165, 202, 33, 20, 57, 66, 131, 168, 99, 242, 23, 4, 97, 134, 37, 208, 245, 70, 63, 100, 103, 174, 211, 8, 29, 66, 41, 140, 177, 74, 251, 32, 107, 106, 143, 12, 217, 254, 45, 72, 109, 78, 183, 220, 111, 38, 75, 16, 149, 186, 49, 4, 41, 82, 115, 152, 115, 226, 7, 20, 81, 118, 53]
S2 = [255, 53, 106, 159, 212, 255, 62, 115, 168, 221, 255, 71, 124, 177, 230, 255, 80, 133, 186, 239, 255, 89, 142, 195, 248, 255, 98, 151, 204, 1, 255, 107, 160, 213, 10, 255, 116, 169, 222, 19, 255, 125, 178, 231, 28, 255, 134, 187, 240, 37, 255, 143, 196, 249, 46, 255, 152, 205, 2, 55, 255, 161, 214, 11]
def model(vals):
    out = 0
    for i, v in enumerate(vals):
        if v & 0x80: out |= 1 << i
    return out
class Unmasked512SourceAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, size in [([98, 178, 126, 72, 41, 209], 2, ('x', 17), 6), ([98, 146, 126, 72, 41, 255], 7, ('x', 31), 6), ([98, 178, 126, 72, 41, 192], 0, ('x', 16), 6), ([98, 178, 126, 72, 41, 220], 3, ('x', 20), 6), ([98, 146, 126, 72, 41, 200], 1, ('x', 24), 6), ([98, 178, 126, 72, 41, 234], 5, ('x', 18), 6), ([98, 178, 126, 72, 41, 247], 6, ('x', 23), 6), ([98, 146, 126, 72, 41, 230], 4, ('x', 30), 6), ([98, 146, 126, 72, 41, 209], 2, ('x', 25), 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovb2m", ("k", a), b, 64, None, size))
                base = [98, 178, 126, 72, 41, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 50), (1, 162), (1, 186), (1, 182), (2, 254), (2, 118), (2, 122), (2, 6), (2, 62), (2, 124), (2, 125), (2, 127), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 64), (3, 73), (3, 74), (3, 79), (4, 40), (4, 42), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: packb(S1)})
                m.step(dec(mod, [98, 178, 126, 72, 41, 209]))
                self.assertEqual(m.k[2], model(S1))
                m = machine(mod, k={7: 12345}, zmm={31: packb(S2)})
                m.step(dec(mod, [98, 146, 126, 72, 41, 255]))
                self.assertEqual(m.k[7], model(S2))
                m = machine(mod, k={0: (1 << 64) - 1}, zmm={16: packb(S2)})
                m.step(dec(mod, [98, 178, 126, 72, 41, 192]))
                self.assertEqual(m.k[0], model(S2))
                m = machine(mod, k={1: 999}, zmm={24: packb(S1)})
                m.step(dec(mod, [98, 146, 126, 72, 41, 200]))
                self.assertEqual(m.k[1], model(S1))
                # other k registers untouched
                self.assertEqual(m.k[2], 0)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, zmm={17: packb([0x80] + [0x7F] * 63)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 209])); self.assertEqual(m.k[2], 1)
            m = machine(mod, zmm={17: packb([0x7F] * 63 + [0xFF])})
            m.step(dec(mod, [98, 178, 126, 72, 41, 209])); self.assertEqual(m.k[2], 1 << 63)
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: packb([0x00, 0x7F] * 32)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, zmm={17: packb([0x80, 0xFF] * 32)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 209])); self.assertEqual(m.k[2], (1 << 64) - 1)
            # low bits of each byte do not leak into the mask
            m = machine(mod, zmm={17: packb([0x01, 0x40, 0x7E, 0x81] * 16)})
            m.step(dec(mod, [98, 178, 126, 72, 41, 209]))
            self.assertEqual(m.k[2], model([0x01, 0x40, 0x7E, 0x81] * 16))
if __name__ == "__main__": unittest.main()
