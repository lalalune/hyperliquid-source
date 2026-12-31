import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
MODULES = [staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC1 = [0x3F800000, 0x40000000, 0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00000, 0x00000001]
SRC2 = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3]
OLD = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
def model(src1, src2, old, mask, z, imm):
    select = imm & 1
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(src2[i & 3] if i >> 2 == select else src1[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vinsertf32x4(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x01], 17, ("x", 5), 4 | 1 << 5 | 2 << 13, 7), ([0x62, 0xE3, 0x5D, 0xAA, 0x18, 0xCD, 0x00], 17, ("x", 5), 4 | 0 << 5 | 2 << 13 | 1 << 16, 7), ([0x62, 0x23, 0x5D, 0xA7, 0x18, 0xFD, 0x01], 31, ("x", 21), 20 | 1 << 5 | 7 << 13 | 1 << 16, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x18, 0xC0, 0x00], 16, ("x", 0), 0 | 0 << 5 | 1 << 13, 7), ([0x62, 0x83, 0x5D, 0x22, 0x18, 0xCF, 0x01], 17, ("x", 31), 20 | 1 << 5 | 2 << 13, 7), ([0x62, 0x23, 0x7D, 0x23, 0x18, 0xC0, 0x00], 24, ("x", 16), 16 | 0 << 5 | 3 << 13, 7), ([0x62, 0x43, 0x35, 0xAD, 0x18, 0xC9, 0x01], 25, ("x", 9), 9 | 1 << 5 | 5 << 13 | 1 << 16, 7), ([0x62, 0xA3, 0x75, 0x26, 0x18, 0xE1, 0x00], 20, ("x", 17), 17 | 0 << 5 | 6 << 13, 7), ([0x62, 0xA3, 0x75, 0x22, 0x18, 0xC9, 0x01], 17, ("x", 17), 17 | 1 << 5 | 2 << 13, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vinsertf32x4", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x01]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xDD), (2, 0x59), (2, 0x5C), (2, 0x5E), (2, 0x5F), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (4, 0x17), (4, 0x19), (4, 0x00), (4, 0xFF), (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm, raw in [(1, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x01]), (0, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x00]), (3, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x03]), (2, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x02]), (255, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0xFF])]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0xF0, 0x0F, 0x1FF]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC1) | (0xFF << 256), 5: packd(SRC2) | (0xFF << 128)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, imm) & ((1 << 128) - 1), (imm, hex(mask)))
                        rawz = list(raw); rawz[3] |= 0x80
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC1) | (0xFF << 256), 5: packd(SRC2) | (0xFF << 128)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(SRC1), 5: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x5D, 0x2A, 0x18, 0xCD, 0x01]))
                self.assertEqual([(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(8)], SRC1[:4] + SRC2)
                m = machine(mod, k={2: 0xA5}, ymm={17: packd(OLD)})
                m.step(dec(mod, [0x62, 0xA3, 0x75, 0x22, 0x18, 0xC9, 0x01]))
                self.assertEqual(m.zmm[17], model(OLD, OLD[:4], OLD, 0xA5, 0, 1))
                m = machine(mod, k={5: 0xC3}, ymm={25: packd(OLD), 9: packd(SRC1) | packd(SRC2) << 128})
                m.step(dec(mod, [0x62, 0x43, 0x35, 0xAD, 0x18, 0xC9, 0x01]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC1[:4], OLD, 0xC3, 1, 1))
if __name__ == "__main__": unittest.main()
