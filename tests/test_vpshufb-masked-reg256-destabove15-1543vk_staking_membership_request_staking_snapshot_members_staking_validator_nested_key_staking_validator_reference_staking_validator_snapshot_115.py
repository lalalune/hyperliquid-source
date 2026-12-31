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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

S1 = list(range(0x10, 0x30))
IDX = [0, 15, 16, 0x80, 0x8F, 0x7F, 1, 14, 0xFF, 3, 0x20, 12, 5, 0x81, 9, 2, 15, 0, 0x80, 7, 0x1F, 4, 11, 0x90, 6, 13, 8, 0x00, 10, 0xF0, 1, 15]
OLD = [0xA0 + i for i in range(32)]
def model(s1, idx, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            j = idx[lane]
            out.append(0 if j & 0x80 else s1[(lane & ~15) | (j & 15)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packb(out)

class MaskedReg256DestAbove15Vpshufb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x55, 0x2A, 0x00, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE2, 0x55, 0xAA, 0x00, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x22, 0x5D, 0xA7, 0x00, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x00, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x55, 0x2A, 0x00, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x22, 0x7D, 0x23, 0x00, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x42, 0x35, 0xAD, 0x00, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA2, 0x75, 0x26, 0x00, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA2, 0x75, 0x22, 0x00, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshufb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x55, 0x2A, 0x00, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x51), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0x01), (4, 0x46), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x99999999, 0x66666666, 0x0000FFFF, 0xFFFF0000, 0x1FFFFFFFF, 0xFFFFFFFFFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(IDX)})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x00, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(IDX)})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0xAA, 0x00, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xAAAAAAAA}, ymm={17: packb(S1)})
                m.step(dec(mod, [0x62, 0xA2, 0x75, 0x22, 0x00, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0x3C3C3C3C}, ymm={25: packb(OLD), 9: packb(IDX)})
                m.step(dec(mod, [0x62, 0x42, 0x35, 0xAD, 0x00, 0xC9]))
                self.assertEqual(m.zmm[25], model(IDX, IDX, OLD, 0x3C3C3C3C, 1))
if __name__ == "__main__": unittest.main()
