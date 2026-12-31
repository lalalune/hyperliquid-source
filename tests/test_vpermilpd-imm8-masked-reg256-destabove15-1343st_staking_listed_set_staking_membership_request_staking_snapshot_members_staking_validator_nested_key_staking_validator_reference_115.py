import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

SRC = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x1111222233334444, 0x5555666677778888]
OLD = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            out.append(src[(lane & ~1) | ((imm >> lane) & 1)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)

class MaskedReg256DestAbove15VpermilpdImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xFD, 0x2A, 0x05, 0xCC, 0x05], 17, ("x", 4), 82, 7), ([0x62, 0xE3, 0xFD, 0xAA, 0x05, 0xCC, 0x05], 17, ("x", 4), 90, 7), ([0x62, 0x23, 0xFD, 0xAF, 0x05, 0xFC, 0xFF], 31, ("x", 20), 4095, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x05, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x83, 0xFD, 0x2A, 0x05, 0xCF, 0x5A], 17, ("x", 31), 1442, 7), ([0x62, 0x23, 0xFD, 0x2B, 0x05, 0xC0, 0x01], 24, ("x", 16), 19, 7), ([0x62, 0xA3, 0xFD, 0x2E, 0x05, 0xE1, 0x63], 20, ("x", 17), 1590, 7), ([0x62, 0x43, 0xFD, 0xAD, 0x05, 0xC9, 0x07], 25, ("x", 9), 125, 7), ([0x62, 0xA3, 0xFD, 0x2A, 0x05, 0xC9, 0x05], 17, ("x", 17), 82, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermilpd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x2A, 0x05, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF9), (2, 0xED), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x04), (4, 0x06), (4, 0x0D), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x1F]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x05, 0xCC, 0x05]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, 0x05), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, 0x05) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0xAA, 0x05, 0xCC, 0x05]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, 0x05), hex(mask))
                for imm in [0, 1, 5, 0x0F, 0x63, 0xFF]:
                    m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x05, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, 0xF, 0, imm), imm)
                m = machine(mod, k={2: 0xD}, ymm={17: packq(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x2A, 0x05, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xD, 0, 5))
                m = machine(mod, k={5: 0xB}, ymm={25: packq(OLD), 9: packq(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0xAD, 0x05, 0xC9, 0x07]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0xB, 1, 7))
if __name__ == "__main__": unittest.main()
