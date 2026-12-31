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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x12345678, 0xABCDEF01, 0x00FF00FF]
OLD = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3]
def model(src, old, mask, z, lane):
    sel = src[lane * 4:(lane + 1) * 4]
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(sel[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vextracti32x4(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, 0x01], 17, ("x", 4), 2 | 1 << 4, 7), ([0x62, 0xB3, 0x7D, 0xAA, 0x39, 0xE1, 0x00], 17, ("x", 4), 2 | 1 << 3, 7), ([0x62, 0x83, 0x7D, 0xAF, 0x39, 0xE7, 0x01], 31, ("x", 20), 7 | 1 << 3 | 1 << 4, 7), ([0x62, 0xB3, 0x7D, 0x29, 0x39, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x23, 0x7D, 0x2A, 0x39, 0xF9, 0x01], 17, ("x", 31), 2 | 1 << 4, 7), ([0x62, 0x83, 0x7D, 0x2B, 0x39, 0xC0, 0x01], 24, ("x", 16), 3 | 1 << 4, 7), ([0x62, 0x13, 0x7D, 0xAD, 0x39, 0xC9, 0x00], 25, ("x", 9), 5 | 1 << 3, 7), ([0x62, 0xA3, 0x7D, 0x2E, 0x39, 0xCC, 0x01], 20, ("x", 17), 6 | 1 << 4, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x39, 0xC9, 0x01], 17, ("x", 17), 2 | 1 << 4, 7), ([0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, 0x03], 17, ("x", 4), 2 | 1 << 4, 7), ([0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, 0x02], 17, ("x", 4), 2, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vextracti32x4", ("x", a), b, 16, cc, size))
                base = [0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, 0x01]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xB2), (1, 0xB1), (1, 0xB0), (1, 0xBB), (1, 0xB7), (2, 0xFD), (2, 0x79), (2, 0x7C), (2, 0x7E), (2, 0x75), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (3, 0x22), (4, 0x38), (4, 0x3A), (4, 0x00), (4, 0xFF), (5, 0x61), (5, 0x21), (5, 0xA1)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x1F]:
                    for lane, imm in [(0, 0x00), (1, 0x01)]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 128), 4: packd(SRC) | (0xFF << 256)})
                        m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, lane), (hex(mask), lane))
                        self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, lane), (hex(mask), lane))
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 128), 4: packd(SRC) | (0xFF << 256)})
                        m.step(dec(mod, [0x62, 0xB3, 0x7D, 0xAA, 0x39, 0xE1, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, lane), (hex(mask), lane))
                m = machine(mod, k={2: 0xF}, ymm={17: packd(OLD), 4: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x39, 0xE1, 0x01]))
                self.assertEqual([(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(4)], SRC[4:])
                m = machine(mod, k={2: 0xA}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x39, 0xC9, 0x01]))
                self.assertEqual(m.zmm[17], model(SRC, SRC[:4], 0xA, 0, 1))
                m = machine(mod, k={5: 0xC}, ymm={25: packd(OLD), 9: packd(SRC)})
                m.step(dec(mod, [0x62, 0x13, 0x7D, 0xAD, 0x39, 0xC9, 0x00]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0xC, 1, 0))
if __name__ == "__main__": unittest.main()
