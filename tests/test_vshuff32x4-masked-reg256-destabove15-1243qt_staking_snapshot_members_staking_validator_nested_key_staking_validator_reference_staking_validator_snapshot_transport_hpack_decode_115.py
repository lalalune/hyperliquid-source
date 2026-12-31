import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

S1 = [0x00000000, 0x3F800000, 0xBF800000, 0x7F800000, 0xFF800000, 0x12345678, 0xABCDEF01, 0x00000001]
S2 = [0xFFFFFFFF, 0x80000000, 0x7FFFFFFF, 0x40000000, 0xC0000000, 0x87654321, 0x10FEDCBA, 0xFFFFFFFE]
OLD = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3, 0xE4E4E4E4, 0xF5F5F5F5, 0x06060606, 0x17171717]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane128 in range(2):
        base = lane128 * 4
        sel = [s1[base + (imm & 3)], s1[base + (imm >> 2 & 3)], s2[base + (imm >> 4 & 3)], s2[base + (imm >> 6 & 3)]]
        for j in range(4):
            i = base + j
            if mask >> i & 1: out.append(sel[j])
            elif z: out.append(0)
            else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vshuff32x4(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x55, 0x2A, 0x23, 0xCC, 0x1B], 17, ("x", 4), 13906, 7), ([0x62, 0xE3, 0x55, 0xAA, 0x23, 0xCC, 0x1B], 17, ("x", 4), 13914, 7), ([0x62, 0x23, 0x5D, 0xA7, 0x23, 0xFC, 0xE4], 31, ("x", 20), 117071, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x23, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x83, 0x55, 0x2A, 0x23, 0xCF, 0x55], 17, ("x", 31), 43602, 7), ([0x62, 0x23, 0x7D, 0x23, 0x23, 0xC0, 0xAA], 24, ("x", 16), 87299, 7), ([0x62, 0x43, 0x35, 0xAD, 0x23, 0xC9, 0x39], 25, ("x", 9), 29341, 7), ([0x62, 0xA3, 0x75, 0x26, 0x23, 0xE1, 0x1B], 20, ("x", 17), 14102, 7), ([0x62, 0xA3, 0x75, 0x22, 0x23, 0xC9, 0x1B], 17, ("x", 17), 14098, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vshuff32x4", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x55, 0x2A, 0x23, 0xCC, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x51), (3, 0x28), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (4, 0x00), (4, 0xFF), (4, 0x43), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0xF0, 0x0F, 0x1FF]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x55, 0x2A, 0x23, 0xCC, 0x1B]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x55, 0xAA, 0x23, 0xCC, 0x1B]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0x1B), hex(mask))
                for imm in [0, 0x1B, 0xE4, 0x55, 0xAA, 0xFF, 0x39, 0x00]:
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 5: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x55, 0x2A, 0x23, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFF, 0, imm), imm)
                m = machine(mod, k={2: 0xA5}, ymm={17: packd(S1)})
                m.step(dec(mod, [0x62, 0xA3, 0x75, 0x22, 0x23, 0xC9, 0x1B]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xA5, 0, 0x1B))
                m = machine(mod, k={5: 0xC3}, ymm={25: packd(OLD), 9: packd(S2)})
                m.step(dec(mod, [0x62, 0x43, 0x35, 0xAD, 0x23, 0xC9, 0x39]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC3, 1, 0x39))
if __name__ == "__main__": unittest.main()
