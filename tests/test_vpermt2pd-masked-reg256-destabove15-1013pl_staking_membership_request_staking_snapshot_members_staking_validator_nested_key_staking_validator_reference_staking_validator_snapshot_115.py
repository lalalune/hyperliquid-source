import struct, sys, unittest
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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

TABLE1 = [0x3FF0000000000001, 0xBFF0000000000002, 0x7FF4000000000003, 0x0000000000000004]
INDEX = [0, 6, 0xFFFFFFFFFFFFFFF7, 3]
TABLE2 = [0x4000000000000005, 0xC000000000000006, 0xFFF8000000000007, 0x8000000000000008]
def model(table1, index, table2, mask, z):
    table = list(table1) + list(table2)
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(table[index[i] & 7])
        elif z: out.append(0)
        else: out.append(table1[i])
    return packq(out)

class MaskedReg256DestAbove15Vpermt2pd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x7F, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x7F, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x7F, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x7F, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x7F, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x7F, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x7F, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x7F, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ([0x62, 0xA2, 0xFD, 0x22, 0x7F, 0xCA], 17, ("x", 18), 16 | 2 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermt2pd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x7F, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x7E), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC, 0x6, 0xFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(TABLE1) | (0xFF << 256), 3: packq(INDEX), 4: packq(TABLE2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x7F, 0xCC]))
                    self.assertEqual(m.zmm[17], model(TABLE1, INDEX, TABLE2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(TABLE1, INDEX, TABLE2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(TABLE1) | (0xFF << 256), 3: packq(INDEX), 4: packq(TABLE2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x7F, 0xCC]))
                    self.assertEqual(m.zmm[17], model(TABLE1, INDEX, TABLE2, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(TABLE1), 3: packq(INDEX), 4: packq(TABLE2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x7F, 0xCC]))
                self.assertEqual(m.zmm[17], packq([TABLE1[0], TABLE2[2], TABLE2[3], TABLE1[3]]))
                idx = [4, 1, 0x123456789ABCDEF2, 5]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(TABLE1), 3: packq(idx), 4: packq(TABLE2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x7F, 0xCC]))
                self.assertEqual(m.zmm[17], packq([TABLE2[0], TABLE1[1], TABLE1[2], TABLE2[1]]))
                m = machine(mod, k={2: 0xA}, ymm={17: packq(INDEX), 4: packq(TABLE2)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x7F, 0xCC]))
                self.assertEqual(m.zmm[17], model(INDEX, INDEX, TABLE2, 0xA, 0))
                m = machine(mod, k={2: 0x5}, ymm={17: packq(TABLE2), 3: packq(INDEX)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x7F, 0xC9]))
                self.assertEqual(m.zmm[17], model(TABLE2, INDEX, TABLE2, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(TABLE1), 8: packq(INDEX), 9: packq(TABLE2)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x7F, 0xC9]))
                self.assertEqual(m.zmm[25], model(TABLE1, INDEX, TABLE2, 0x9, 1))
if __name__ == "__main__": unittest.main()
