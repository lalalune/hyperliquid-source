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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
OLD = packd([(0xA5000000 + 0x01010101 * i) & 0xFFFFFFFF for i in range(16)])
SRCB = packd([(0x3C3C0000 + 0x11111111 * i) & 0xFFFFFFFF for i in range(16)])
SRCC = packd([(0x0FF00000 + 0x22222222 * i) & 0xFFFFFFFF for i in range(16)])
def model(mask, z, imm, old=OLD, b=SRCB, c=SRCC):
    out = 0
    for lane in range(16):
        if mask >> lane & 1:
            val = 0
            for bit in range(32):
                idx = (((old >> (32*lane+bit)) & 1) << 2) | (((b >> (32*lane+bit)) & 1) << 1) | ((c >> (32*lane+bit)) & 1)
                val |= ((imm >> idx) & 1) << bit
        elif z:
            val = 0
        else:
            val = (old >> (32 * lane)) & 0xFFFFFFFF
        out |= val << (32 * lane)
    return out
BASE = [98, 163, 85, 74, 37, 211, 150]
class Masked512DestAbove15Src1LowSrc2Above15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 163, 85, 74, 37, 211, 150],18,19,76882), ([98, 163, 85, 202, 37, 211, 150],18,19,76890), ([98, 3, 5, 207, 37, 255, 255],31,31,130815), ([98, 163, 125, 73, 37, 192, 0],16,16,1), ([98, 3, 53, 77, 37, 195, 232],24,27,118933), ([98, 131, 109, 203, 37, 200, 85],17,24,43563), ([98, 35, 13, 78, 37, 242, 18],30,18,9446), ([98, 163, 69, 204, 37, 252, 165],23,20,84604)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogd", ("x", a), ("x", b), 4, cc, 7))
                bad = []
                for idx, val in [(1,0xE3),(1,0xB3),(1,0xA2),(1,0xA1),(2,0xD5),(2,0x51),(2,0x54),(2,0x56),(3,0x42),(3,0x5A),(3,0x0A),(3,0x2A),(3,0x6A),(3,0x48),(4,0x24),(4,0x26),(5,0x53),(5,0x13),(5,0x03)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x96, 0xFF, 0x00, 0xE8, 0x55, 0x12, 0xA5]:
                    for z in [0, 1]:
                        for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                            m = machine(mod, k={2: mask}, zmm={18: OLD, 5: SRCB, 19: SRCC})
                            m.step(dec(mod, [98, 163, 85, 74, 37, 211, 0][:-1] + [imm] if not z else [98, 163, 85, 202, 37, 211, 0][:-1] + [imm]))
                            self.assertEqual(m.zmm[18], model(mask, z, imm), (imm, z, hex(mask)))
                            self.assertEqual(m.xmm[18], m.zmm[18] & ((1 << 128) - 1))
                            self.assertEqual(m.zmm[5], SRCB); self.assertEqual(m.zmm[19], SRCC)
                m = machine(mod, k={7: 0xFFFF}, zmm={31: OLD, 15: SRCB})
                m.step(dec(mod, [98, 3, 5, 207, 37, 255, 255]))
                self.assertEqual(m.zmm[31], model(0xFFFF, 1, 0xFF, c=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={16: OLD, 0: SRCB})
                m.step(dec(mod, [98, 163, 125, 73, 37, 192, 150]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, 0x96, c=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={18: OLD, 5: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 85, 74, 37, 211, 150])); self.assertEqual(m.zmm[18], OLD)
            m = machine(mod, k={2: 0}, zmm={18: OLD, 5: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 85, 202, 37, 211, 150])); self.assertEqual(m.zmm[18], 0)
            m = machine(mod, k={2: 1<<15}, zmm={18: OLD, 5: SRCB, 19: SRCC})
            m.step(dec(mod, [98, 163, 85, 202, 37, 211, 150]))
            self.assertEqual(m.zmm[18], model(1<<15, 1, 0x96))
            self.assertEqual(m.zmm[18] & ((1<<480)-1), 0)
if __name__ == "__main__": unittest.main()
