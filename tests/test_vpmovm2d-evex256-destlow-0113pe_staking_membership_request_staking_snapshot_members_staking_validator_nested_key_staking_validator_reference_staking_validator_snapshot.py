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
        if mask >> lane & 1: out |= 0xFFFFFFFF << (32 * lane)
    return out
BASE = [98, 242, 126, 40, 56, 221]
ALL = (1 << 512) - 1
class MaskSrc256DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, kk in [([98, 242, 126, 40, 56, 221],3,5), ([98, 242, 126, 40, 56, 192],0,0), ([98, 114, 126, 40, 56, 255],15,7), ([98, 114, 126, 40, 56, 193],8,1), ([98, 242, 126, 40, 56, 254],7,6), ([98, 114, 126, 40, 56, 242],14,2), ([98, 242, 126, 40, 56, 203],1,3), ([98, 114, 126, 40, 56, 204],9,4), ([98, 114, 126, 40, 56, 248],15,0), ([98, 242, 126, 40, 56, 199],0,7), ([98, 114, 126, 40, 56, 229],12,5), ([98, 242, 126, 40, 56, 237],5,5)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.size), ("vpmovm2d", ("x", a), ("k", kk), 4, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xD2),(1,0xB2),(1,0xF1),(1,0xF3),(1,0xFE),(2,0x7D),(2,0x7F),(2,0x7C),(2,0xFE),(2,0x72),(2,0x7A),(3,0x08),(3,0x48),(3,0xA8),(3,0x2C),(3,0x29),(3,0x20),(4,0x39),(4,0x37),(4,0x28),(5,0x9D),(5,0x5D),(5,0x1D)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0xA5, 0x1AA, 0xFF00]:
                    m = machine(mod, k={5: mask}, zmm={3: ALL})
                    m.step(dec(mod, [98, 242, 126, 40, 56, 221]))
                    self.assertEqual(m.zmm[3], model(mask & 0xFF), hex(mask))
                    self.assertEqual(m.xmm[3], m.zmm[3] & ((1 << 128) - 1))
                    self.assertEqual(m.k[5], mask)
                m = machine(mod, k={7: 0x81}, zmm={15: ALL})
                m.step(dec(mod, [98, 114, 126, 40, 56, 255])); self.assertEqual(m.zmm[15], model(0x81))
                m = machine(mod, k={0: 0x3C}, zmm={0: ALL})
                m.step(dec(mod, [98, 242, 126, 40, 56, 192])); self.assertEqual(m.zmm[0], model(0x3C))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={3: ALL})
            m.step(dec(mod, [98, 242, 126, 40, 56, 221])); self.assertEqual(m.zmm[3], 0)
            m = machine(mod, k={5: 0xFF}, zmm={3: 0})
            m.step(dec(mod, [98, 242, 126, 40, 56, 221])); self.assertEqual(m.zmm[3], (1 << 256) - 1)
            m = machine(mod, k={5: 1 << 7}, zmm={3: ALL})
            m.step(dec(mod, [98, 242, 126, 40, 56, 221]))
            self.assertEqual(m.zmm[3], 0xFFFFFFFF << (32 * 7))
if __name__ == "__main__": unittest.main()
