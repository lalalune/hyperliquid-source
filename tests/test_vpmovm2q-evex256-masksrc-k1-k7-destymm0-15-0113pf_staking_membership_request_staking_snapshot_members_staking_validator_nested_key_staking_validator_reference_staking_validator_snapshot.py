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
    for lane in range(4):
        if mask >> lane & 1: out |= ((1 << 64) - 1) << (64 * lane)
    return out
OLD = (1 << 512) - 1
BASE = [98, 242, 254, 40, 56, 221]
class MaskSrc256Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, kk in [([98, 242, 254, 40, 56, 221],3,5), ([98, 114, 254, 40, 56, 255],15,7), ([98, 242, 254, 40, 56, 193],0,1), ([98, 114, 254, 40, 56, 203],9,3), ([98, 114, 254, 40, 56, 197],8,5), ([98, 242, 254, 40, 56, 254],7,6), ([98, 242, 254, 40, 56, 220],3,4), ([98, 114, 254, 40, 56, 226],12,2), ([98, 242, 254, 40, 56, 201],1,1), ([98, 242, 254, 40, 56, 239],5,7), ([98, 114, 254, 40, 56, 211],10,3), ([98, 114, 254, 40, 56, 246],14,6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovm2q", ("x", a), ("k", kk), 4, kk, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xD2),(1,0xE2),(1,0xF1),(1,0xF0),(1,0xF3),(2,0x7E),(2,0xF6),(2,0xFA),(2,0xFC),(2,0xFF),(2,0xFD),(3,0xA8),(3,0x48),(3,0x08),(3,0x68),(3,0x38),(3,0x20),(3,0x29),(3,0x2F),(4,0x39),(4,0x37),(4,0x28),(4,0x00),(4,0xFF),(5,0xD8),(5,0x5D),(5,0x1D)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE); bad.append([0xF3] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 1, 1 << 3, 0x9, 0xF0, 0xFF, (1 << 64) - 1]:
                    m = machine(mod, k={5: mask}, zmm={3: OLD})
                    m.step(dec(mod, [98, 242, 254, 40, 56, 221]))
                    self.assertEqual(m.zmm[3], model(mask), hex(mask))
                    self.assertEqual(m.xmm[3], model(mask) & ((1 << 128) - 1), hex(mask))
                m = machine(mod, k={7: 0x9}, zmm={15: OLD})
                m.step(dec(mod, [98, 114, 254, 40, 56, 255])); self.assertEqual(m.zmm[15], model(0x9))
                m = machine(mod, k={1: 0xF}, zmm={0: OLD})
                m.step(dec(mod, [98, 242, 254, 40, 56, 193])); self.assertEqual(m.zmm[0], (1 << 256) - 1)
                m = machine(mod, k={3: 0x5}, zmm={9: OLD})
                m.step(dec(mod, [98, 114, 254, 40, 56, 203])); self.assertEqual(m.zmm[9], model(0x5))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={3: OLD})
            m.step(dec(mod, [98, 242, 254, 40, 56, 221])); self.assertEqual(m.zmm[3], 0)
            m = machine(mod, k={5: 0xF}, zmm={3: OLD})
            m.step(dec(mod, [98, 242, 254, 40, 56, 221])); self.assertEqual(m.zmm[3], (1 << 256) - 1)
            m = machine(mod, k={5: 1}, zmm={3: OLD})
            m.step(dec(mod, [98, 242, 254, 40, 56, 221])); self.assertEqual(m.zmm[3], (1 << 64) - 1)
            m = machine(mod, k={5: 1 << 3}, zmm={3: OLD})
            m.step(dec(mod, [98, 242, 254, 40, 56, 221])); self.assertEqual(m.zmm[3], ((1 << 64) - 1) << 192)
            m = machine(mod, k={5: 1 << 4}, zmm={3: OLD})
            m.step(dec(mod, [98, 242, 254, 40, 56, 221])); self.assertEqual(m.zmm[3], 0)
if __name__ == "__main__": unittest.main()
