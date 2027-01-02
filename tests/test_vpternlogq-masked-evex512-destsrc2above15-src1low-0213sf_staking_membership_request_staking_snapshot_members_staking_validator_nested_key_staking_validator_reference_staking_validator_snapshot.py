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
BASE = [98, 163, 229, 205, 37, 229, 150]
class Masked512DestSrc2Above15Src1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 163, 229, 205, 37, 229, 150],20,21,38461), ([98, 131, 253, 73, 37, 199, 255],16,31,65281), ([98, 35, 133, 207, 37, 248, 0],31,16,255), ([98, 3, 181, 77, 37, 202, 170],25,26,43669), ([98, 35, 189, 202, 37, 194, 85],24,18,21898), ([98, 163, 245, 78, 37, 206, 60],17,22,15382), ([98, 35, 141, 204, 37, 244, 129],30,20,33260), ([98, 131, 197, 79, 37, 248, 232],23,24,59511), ([98, 35, 157, 201, 37, 225, 23],28,17,6089), ([98, 163, 173, 75, 37, 211, 105],18,19,27043), ([98, 35, 237, 205, 37, 221, 150],27,21,38445), ([98, 131, 133, 201, 37, 199, 15],16,31,4089)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,0xE3),(1,0xB3),(1,0xA2),(1,0xA1),(2,0x65),(2,0xE1),(2,0xE4),(2,0xE7),(3,0x8D),(3,0xED),(3,0xDD),(3,0xC5),(3,0xC8),(4,0x24),(4,0x26),(5,0x65),(5,0xA5),(5,0x25)]:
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
                            m = machine(mod, k={5: mask}, zmm={20: OLD, 3: SRC1, 21: SRC2})
                            m.step(dec(mod, [98, 163, 229, 205, 37, 229, 0][:-1] + [imm] if z else [98, 163, 229, 77, 37, 229, 0][:-1] + [imm]))
                            self.assertEqual(m.zmm[20], model(mask, z, imm), (z, hex(imm), hex(mask)))
                            self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                            self.assertEqual((m.zmm[3], m.zmm[21]), (SRC1, SRC2))
                m = machine(mod, k={7: 0xFF}, zmm={31: OLD, 15: SRC1, 16: SRC2})
                m.step(dec(mod, [98, 35, 133, 207, 37, 248, 150])); self.assertEqual(m.zmm[31], model(0xFF, 1, 0x96))
                m = machine(mod, k={1: 0x55}, zmm={16: OLD, 0: SRC1, 31: SRC2})
                m.step(dec(mod, [98, 131, 253, 73, 37, 199, 232])); self.assertEqual(m.zmm[16], model(0x55, 0, 0xE8))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={20: OLD, 3: SRC1, 21: SRC2})
            m.step(dec(mod, [98, 163, 229, 77, 37, 229, 150])); self.assertEqual(m.zmm[20], OLD)
            m = machine(mod, k={5: 0}, zmm={20: OLD, 3: SRC1, 21: SRC2})
            m.step(dec(mod, [98, 163, 229, 205, 37, 229, 150])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={5: 0xFF}, zmm={20: OLD, 3: SRC1, 21: SRC2})
            m.step(dec(mod, [98, 163, 229, 205, 37, 229, 150]))
            self.assertEqual(m.zmm[20], OLD ^ SRC1 ^ SRC2)
            m = machine(mod, k={5: 1<<7}, zmm={20: OLD, 3: SRC1, 21: SRC2})
            m.step(dec(mod, [98, 163, 229, 205, 37, 229, 255]))
            self.assertEqual(m.zmm[20], model(1<<7, 1, 0xFF))
            self.assertEqual(m.zmm[20] >> (64*7), 0xFFFFFFFFFFFFFFFF)
if __name__ == "__main__": unittest.main()
