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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

IDX = [0x3F800000, 0xBF000000, 0x7F800001, 0x00000001, 0xC0200000, 0x40490FDB, 0xFFC00000, 0x12345678]
TABLE = [0x40000000, 0x3E800000, 0xFF800000, 0x80000000, 0x42F60000, 0xBE800000, 0x7FC00000, 0x87654321]
OLD = [0xA0000000 + i for i in range(8)]
def model(idx, table, old, mask, z):
    out = []
    for i in range(8):
        lane, j = i // 4, i % 4
        elem = idx[lane * 4 + 2 + j // 2] if j % 2 == 0 else table[lane * 4 + 2 + j // 2]
        if mask >> i & 1: out.append(elem)
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vunpckhps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x64, 0x2A, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x64, 0xA7, 0x15, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7C, 0x29, 0x15, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x64, 0xAA, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1C, 0x22, 0x15, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x04, 0x2B, 0x15, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3C, 0xAD, 0x15, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x04, 0x26, 0x15, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ([0x62, 0xA1, 0x7C, 0x22, 0x15, 0xCA], 17, ("x", 18), 16 | 2 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vunpckhps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x64, 0x2A, 0x15, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xE4), (2, 0x60), (2, 0x65), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x14), (4, 0x12), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x18]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(IDX), 4: packd(TABLE)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(IDX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(IDX), 4: packd(TABLE)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0xAA, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(IDX), 4: packd(TABLE)})
                m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x15, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, IDX[2])
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, TABLE[2])
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, IDX[3])
                self.assertEqual((m.zmm[17] >> 96) & 0xFFFFFFFF, TABLE[3])
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFF, IDX[6])
                self.assertEqual((m.zmm[17] >> 160) & 0xFFFFFFFF, TABLE[6])
                self.assertEqual((m.zmm[17] >> 192) & 0xFFFFFFFF, IDX[7])
                self.assertEqual((m.zmm[17] >> 224) & 0xFFFFFFFF, TABLE[7])
                # destination aliasing src1: src1 is old dest, read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(IDX), 4: packd(TABLE)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x15, 0xCC]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, IDX, 0xAA, 0))
                # destination aliasing src2
                m = machine(mod, k={2: 0x55}, ymm={17: packd(TABLE), 3: packd(IDX)})
                m.step(dec(mod, [0x62, 0xA1, 0x64, 0x2A, 0x15, 0xC9]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, TABLE, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 8: packd(IDX), 9: packd(TABLE)})
                m.step(dec(mod, [0x62, 0x41, 0x3C, 0xAD, 0x15, 0xC9]))
                self.assertEqual(m.zmm[25], model(IDX, TABLE, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
