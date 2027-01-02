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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
OLDQ = [0xA500000000000000 + i * 0x1111111111111111 for i in range(8)]
SRC1Q = [0xFF00FF00FF00FF00 ^ (i * 0x0101010101010101) for i in range(8)]
SRC2Q = [0x0F0F0F0F0F0F0F0F ^ (i * 0x1010101010101010) for i in range(8)]
OLD, SRC1, SRC2 = packq(OLDQ), packq(SRC1Q), packq(SRC2Q)
def model(mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            val = 0
            for bit in range(64):
                idx = (((OLDQ[lane] >> bit) & 1) << 2) | (((SRC1Q[lane] >> bit) & 1) << 1) | ((SRC2Q[lane] >> bit) & 1)
                val |= ((imm >> idx) & 1) << bit
            out.append(val)
        else:
            out.append(0 if z else OLDQ[lane])
    return packq(out)
BASE = [98, 243, 213, 202, 37, 227, 150]
class Masked512AllLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 243, 213, 202, 37, 227, 150],4,3,38490), ([98, 243, 213, 74, 37, 227, 150],4,3,38482), ([98, 83, 141, 207, 37, 253, 255],15,13,65519), ([98, 243, 245, 73, 37, 194, 0],0,2,17), ([98, 83, 173, 77, 37, 203, 232],9,11,59557), ([98, 83, 253, 203, 37, 199, 85],8,15,21771), ([98, 115, 197, 78, 37, 230, 170],12,6,43638), ([98, 211, 133, 204, 37, 200, 23],1,8,6140), ([98, 83, 237, 79, 37, 241, 105],14,9,26919), ([98, 243, 149, 201, 37, 248, 15],7,0,4057), ([98, 83, 221, 74, 37, 214, 60],10,14,15426), ([98, 83, 133, 207, 37, 255, 150],15,15,38655)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,0xB3),(1,0xE3),(1,0xF2),(1,0xF1),(1,0xFF),(2,0x55),(2,0xD1),(2,0xD4),(2,0xD7),(3,0x8A),(3,0xEA),(3,0xDA),(3,0xC2),(3,0xC8),(4,0x24),(4,0x26),(5,0x63),(5,0xA3),(5,0x23)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for imm in [0x00, 0xFF, 0x96, 0xAA, 0x55, 0xE8, 0x17, 0x69]:
                        for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C]:
                            m = machine(mod, k={2: mask}, zmm={4: OLD, 5: SRC1, 3: SRC2})
                            m.step(dec(mod, [98, 243, 213, 202, 37, 227, 0][:-1] + [imm] if z else [98, 243, 213, 74, 37, 227, 0][:-1] + [imm]))
                            self.assertEqual(m.zmm[4], model(mask, z, imm), (z, hex(imm), hex(mask)))
                            self.assertEqual(m.xmm[4], m.zmm[4] & ((1 << 128) - 1))
                            self.assertEqual((m.zmm[5], m.zmm[3]), (SRC1, SRC2))
                m = machine(mod, k={7: 0xFF}, zmm={15: OLD, 14: SRC1, 13: SRC2})
                m.step(dec(mod, [98, 83, 141, 207, 37, 253, 150])); self.assertEqual(m.zmm[15], model(0xFF, 1, 0x96))
                m = machine(mod, k={1: 0x55}, zmm={0: OLD, 1: SRC1, 2: SRC2})
                m.step(dec(mod, [98, 243, 245, 73, 37, 194, 232])); self.assertEqual(m.zmm[0], model(0x55, 0, 0xE8))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={4: OLD, 5: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 243, 213, 74, 37, 227, 150])); self.assertEqual(m.zmm[4], OLD)
            m = machine(mod, k={2: 0}, zmm={4: OLD, 5: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 243, 213, 202, 37, 227, 150])); self.assertEqual(m.zmm[4], 0)
            m = machine(mod, k={2: 0xFF}, zmm={4: OLD, 5: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 243, 213, 202, 37, 227, 150]))
            self.assertEqual(m.zmm[4], OLD ^ SRC1 ^ SRC2)
            m = machine(mod, k={2: 1<<7}, zmm={4: OLD, 5: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 243, 213, 202, 37, 227, 255]))
            self.assertEqual(m.zmm[4], model(1<<7, 1, 0xFF))
            self.assertEqual(m.zmm[4] >> (64*7), 0xFFFFFFFFFFFFFFFF)
if __name__ == "__main__": unittest.main()
