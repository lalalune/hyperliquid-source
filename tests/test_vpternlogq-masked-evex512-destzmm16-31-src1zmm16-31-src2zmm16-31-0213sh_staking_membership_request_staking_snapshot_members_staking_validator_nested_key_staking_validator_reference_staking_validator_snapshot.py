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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
OLD = packd([(0xA500000000000000 + 0x0101010101010101 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)])
SRCB = packd([(0x3C3C000000000000 + 0x1111111111111111 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)])
SRCC = packd([(0x0FF0000000000000 + 0x2222222222222222 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)])
def model(mask, z, imm, old=OLD, b=SRCB, c=SRCC):
    out = 0
    for lane in range(8):
        if mask >> lane & 1:
            val = 0
            for bit in range(64):
                idx = (((old >> (64*lane+bit)) & 1) << 2) | (((b >> (64*lane+bit)) & 1) << 1) | ((c >> (64*lane+bit)) & 1)
                val |= ((imm >> idx) & 1) << bit
        elif z:
            val = 0
        else:
            val = (old >> (64 * lane)) & 0xFFFFFFFFFFFFFFFF
        out |= val << (64 * lane)
    return out
BASE = [98, 163, 213, 66, 37, 211, 150]
class Masked512DestSrcsAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 163, 213, 66, 37, 211, 150],18,19,77138), ([98, 163, 213, 194, 37, 211, 150],18,19,77146), ([98, 3, 133, 199, 37, 255, 255],31,31,131071), ([98, 163, 253, 65, 37, 192, 0],16,16,257), ([98, 3, 181, 69, 37, 195, 232],24,27,119189), ([98, 131, 237, 195, 37, 200, 85],17,24,43819), ([98, 35, 141, 70, 37, 242, 18],30,18,9702), ([98, 163, 197, 196, 37, 252, 165],23,20,84860)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,0x43),(1,0xC3),(1,0xA2),(1,0xA1),(2,0x55),(2,0xD1),(2,0xD4),(2,0xD6),(3,0x4A),(3,0x52),(3,0x02),(3,0x22),(3,0x62),(3,0x40),(4,0x24),(4,0x26),(5,0x53),(5,0x13),(5,0x03)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x96, 0xFF, 0x00, 0xE8, 0x55, 0x12, 0xA5]:
                    for z in [0, 1]:
                        for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                            m = machine(mod, k={2: mask}, zmm={18: OLD, 21: SRCB, 19: SRCC})
                            m.step(dec(mod, [98, 163, 213, 66, 37, 211, 0][:-1] + [imm] if not z else [98, 163, 213, 194, 37, 211, 0][:-1] + [imm]))
                            self.assertEqual(m.zmm[18], model(mask, z, imm), (imm, z, hex(mask)))
                            self.assertEqual(m.xmm[18], m.zmm[18] & ((1 << 128) - 1))
                            self.assertEqual(m.zmm[21], SRCB); self.assertEqual(m.zmm[19], SRCC)
                m = machine(mod, k={7: 0xFF}, zmm={31: OLD})
                m.step(dec(mod, [98, 3, 133, 199, 37, 255, 255]))
                self.assertEqual(m.zmm[31], model(0xFF, 1, 0xFF, b=OLD, c=OLD))
                m = machine(mod, k={1: 0x55}, zmm={16: OLD})
                m.step(dec(mod, [98, 163, 253, 65, 37, 192, 150]))
                self.assertEqual(m.zmm[16], model(0x55, 0, 0x96, b=OLD, c=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={18: OLD, 21: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 213, 66, 37, 211, 150])); self.assertEqual(m.zmm[18], OLD)
            m = machine(mod, k={2: 0}, zmm={18: OLD, 21: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 213, 194, 37, 211, 150])); self.assertEqual(m.zmm[18], 0)
            m = machine(mod, k={2: 1<<7}, zmm={18: OLD, 21: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 213, 194, 37, 211, 150]))
            self.assertEqual(m.zmm[18], model(1<<7, 1, 0x96))
            self.assertEqual(m.zmm[18] & ((1<<448)-1), 0)
if __name__ == "__main__": unittest.main()
