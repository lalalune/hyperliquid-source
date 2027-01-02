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
BASE = [98, 227, 213, 197, 37, 227, 150]
class Masked512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 213, 197, 37, 227, 150],20,3,77149), ([98, 227, 253, 65, 37, 192, 255],16,0,130817), ([98, 67, 133, 199, 37, 255, 0],31,15,511), ([98, 67, 173, 69, 37, 201, 170],25,9,87461), ([98, 67, 237, 194, 37, 192, 85],24,8,43818), ([98, 227, 205, 70, 37, 201, 60],17,1,31078), ([98, 67, 221, 196, 37, 246, 129],30,14,66380), ([98, 227, 189, 71, 37, 255, 232],23,7,119175), ([98, 67, 245, 193, 37, 228, 23],28,12,12057), ([98, 195, 229, 67, 37, 210, 105],18,10,54067), ([98, 99, 213, 197, 37, 218, 150],27,2,77149), ([98, 195, 133, 193, 37, 199, 15],16,15,8185)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,0xF3),(1,0xA3),(1,0xE2),(1,0xE1),(2,0x55),(2,0xD1),(2,0xD4),(2,0xD6),(3,0x85),(3,0xA5),(3,0xE5),(3,0xD5),(3,0xCD),(3,0xC0),(4,0x24),(4,0x26),(5,0x63),(5,0xA3),(5,0x23)]:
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
                            m = machine(mod, k={5: mask}, zmm={20: OLD, 21: SRC1, 3: SRC2})
                            m.step(dec(mod, [98, 227, 213, 197, 37, 227, 0][:-1] + [imm] if z else [98, 227, 213, 69, 37, 227, 0][:-1] + [imm]))
                            self.assertEqual(m.zmm[20], model(mask, z, imm), (z, hex(imm), hex(mask)))
                            self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                            self.assertEqual((m.zmm[21], m.zmm[3]), (SRC1, SRC2))
                m = machine(mod, k={7: 0xFF}, zmm={31: OLD, 16: SRC1, 15: SRC2})
                m.step(dec(mod, [98, 67, 253, 199, 37, 255, 150])); self.assertEqual(m.zmm[31], model(0xFF, 1, 0x96))
                m = machine(mod, k={1: 0x55}, zmm={16: OLD, 31: SRC1, 0: SRC2})
                m.step(dec(mod, [98, 227, 133, 65, 37, 192, 232])); self.assertEqual(m.zmm[16], model(0x55, 0, 0xE8))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={20: OLD, 21: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 227, 213, 69, 37, 227, 150])); self.assertEqual(m.zmm[20], OLD)
            m = machine(mod, k={5: 0}, zmm={20: OLD, 21: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 227, 213, 197, 37, 227, 150])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={5: 0xFF}, zmm={20: OLD, 21: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 227, 213, 197, 37, 227, 150]))
            self.assertEqual(m.zmm[20], OLD ^ SRC1 ^ SRC2)
            m = machine(mod, k={5: 1<<7}, zmm={20: OLD, 21: SRC1, 3: SRC2})
            m.step(dec(mod, [98, 227, 213, 197, 37, 227, 255]))
            self.assertEqual(m.zmm[20], model(1<<7, 1, 0xFF))
            self.assertEqual(m.zmm[20] >> (64*7), 0xFFFFFFFFFFFFFFFF)
if __name__ == "__main__": unittest.main()
