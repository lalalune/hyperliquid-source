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

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

IDX = [0, 31, 32, 63, 255, 0xE1, 16, 17, 0x20, 0x3F, 0x40, 0x7F, 0x80, 0x9F, 0xA0, 0xBF, 5, 0x25, 0x45, 0x65, 0x85, 0xA5, 0xC5, 0xE5, 30, 0x1E, 0x3E, 0x5E, 0x7E, 0x9E, 0xBE, 0xDE]
TABLE = [0x80 + i for i in range(32)]
OLD = [0x40 + i for i in range(32)]
def model(idx, table, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1:
            out.append(table[idx[i] & 0x1F])
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)

class MaskedReg256DestAbove15Vpermb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0x8D, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0x8D, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x8D, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0x8D, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x1D, 0x22, 0x8D, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0x8D, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0x8D, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0x8D, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0x8D, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x8C), (4, 0x8E), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x0F0F0F0F, 0x12345678]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packb(IDX), 4: packb(TABLE)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x8D, 0xCC]))
                    self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(IDX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packb(IDX), 4: packb(TABLE)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0x8D, 0xCC]))
                    self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFFFFFF}, ymm={17: packb(OLD), 3: packb(IDX), 4: packb(TABLE)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x8D, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFF, TABLE[0])
                self.assertEqual((m.zmm[17] >> 8) & 0xFF, TABLE[31])
                self.assertEqual((m.zmm[17] >> 16) & 0xFF, TABLE[0])
                self.assertEqual((m.zmm[17] >> 24) & 0xFF, TABLE[31])
                self.assertEqual((m.zmm[17] >> 32) & 0xFF, TABLE[31])
                # destination aliasing src1 indices: indices are old dest, read before write
                m = machine(mod, k={2: 0xAAAAAAAA}, ymm={17: packb(IDX), 4: packb(TABLE)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x8D, 0xCC]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, IDX, 0xAAAAAAAA, 0))
                # destination aliasing src2 table
                m = machine(mod, k={2: 0x55555555}, ymm={17: packb(TABLE), 3: packb(IDX)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0x8D, 0xC9]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, TABLE, 0x55555555, 0))
                m = machine(mod, k={5: 0x80000001}, ymm={25: packb(OLD), 8: packb(IDX), 9: packb(TABLE)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0x8D, 0xC9]))
                self.assertEqual(m.zmm[25], model(IDX, TABLE, OLD, 0x80000001, 1))
if __name__ == "__main__": unittest.main()
