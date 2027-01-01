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
    for lane in range(8):
        if mask >> lane & 1: out |= ((1 << 64) - 1) << (64 * lane)
    return out
OLD = int.from_bytes(bytes(range(64)), "little")
class MaskSrcReg512Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, kk in [([98, 242, 254, 72, 56, 210], 2, 2), ([98, 114, 254, 72, 56, 255], 15, 7), ([98, 242, 254, 72, 56, 193], 0, 1), ([98, 114, 254, 72, 56, 203], 9, 3), ([98, 114, 254, 72, 56, 197], 8, 5), ([98, 242, 254, 72, 56, 254], 7, 6), ([98, 242, 254, 72, 56, 220], 3, 4), ([98, 114, 254, 72, 56, 226], 12, 2), ([98, 242, 254, 72, 56, 201], 1, 1), ([98, 242, 254, 72, 56, 239], 5, 7), ([98, 114, 254, 72, 56, 211], 10, 3), ([98, 114, 254, 72, 56, 246], 14, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovm2q", ("x", a), ("k", kk), 8, kk, 6))
                base = [98, 242, 254, 72, 56, 210]
                bad = []
                for idx, val in [(1, 178), (1, 210), (1, 226), (1, 241), (1, 240), (1, 243), (2, 126), (2, 246), (2, 250), (2, 252), (2, 255), (2, 253), (3, 200), (3, 40), (3, 8), (3, 104), (3, 88), (3, 64), (3, 73), (3, 79), (4, 57), (4, 55), (4, 40), (4, 0), (4, 255), (5, 208), (5, 82), (5, 18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 1, 1 << 7, 0xA5, 0xF0, 0x0F, 0x81, 0xFF00, (1 << 64) - 1]:
                    m = machine(mod, k={2: mask}, zmm={2: OLD})
                    m.step(dec(mod, [98, 242, 254, 72, 56, 210]))
                    self.assertEqual(m.zmm[2], model(mask), hex(mask))
                    self.assertEqual(m.xmm[2], model(mask) & ((1 << 128) - 1), hex(mask))
                m = machine(mod, k={7: 0x81}, zmm={15: OLD})
                m.step(dec(mod, [98, 114, 254, 72, 56, 255]))
                self.assertEqual(m.zmm[15], model(0x81))
                m = machine(mod, k={1: 0xFF}, zmm={0: OLD})
                m.step(dec(mod, [98, 242, 254, 72, 56, 193]))
                self.assertEqual(m.zmm[0], (1 << 512) - 1)
                m = machine(mod, k={3: 0xA5}, zmm={9: OLD})
                m.step(dec(mod, [98, 114, 254, 72, 56, 203]))
                self.assertEqual(m.zmm[9], model(0xA5))
                m = machine(mod, k={5: 0xFF}, zmm={8: OLD})
                m.step(dec(mod, [98, 114, 254, 72, 56, 197]))
                self.assertEqual(m.zmm[8], (1 << 512) - 1)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: OLD})
            m.step(dec(mod, [98, 242, 254, 72, 56, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFF}, zmm={2: OLD})
            m.step(dec(mod, [98, 242, 254, 72, 56, 210])); self.assertEqual(m.zmm[2], (1 << 512) - 1)
            m = machine(mod, k={2: 1}, zmm={2: OLD})
            m.step(dec(mod, [98, 242, 254, 72, 56, 210])); self.assertEqual(m.zmm[2], (1 << 64) - 1)
            m = machine(mod, k={2: 1 << 7}, zmm={2: OLD})
            m.step(dec(mod, [98, 242, 254, 72, 56, 210])); self.assertEqual(m.zmm[2], ((1 << 64) - 1) << 448)
            m = machine(mod, k={2: 0b101}, zmm={2: OLD})
            m.step(dec(mod, [98, 242, 254, 72, 56, 210])); self.assertEqual(m.zmm[2], ((1 << 64) - 1) | (((1 << 64) - 1) << 128))
            self.assertEqual(m.xmm[2], (1 << 64) - 1)
if __name__ == "__main__": unittest.main()
