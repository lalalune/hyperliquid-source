import struct, sys, unittest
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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def fixup(src1, table, old):
    sign = src1 >> 63; exp = src1 >> 52 & 0x7FF; mant = src1 & ((1 << 52) - 1)
    if exp == 0x7FF and mant: token = 0 if mant >> 51 else 1
    elif exp == 0 and mant == 0: token = 2
    elif exp == 0x7FF: token = 4 if sign else 5
    else: token = 6 if sign else 7
    act = table >> (4 * token) & 15
    consts = {3: 0xFFF8000000000000, 4: 0xFFF0000000000000,
              5: 0x7FF0000000000000, 7: 0x8000000000000000, 8: 0,
              9: 0xBFF0000000000000, 10: 0x3FF0000000000000,
              11: 0x3FE0000000000000, 12: 0x4056800000000000,
              13: 0x3FF921FB54442D18, 14: 0x7FEFFFFFFFFFFFFF,
              15: 0xFFEFFFFFFFFFFFFF}
    if act == 0: return old
    if act == 1: return src1
    if act == 2: return src1 | 0x7FF8000000000000
    if act == 6: return sign << 63 | 0x7FF0000000000000
    return consts[act]

SRC_UPPER = 0x1122334455667788 << 64
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x4024000000000000 | (0xFF << 300)
UPPER = SRC_UPPER & ((1 << 128) - 1)
TABLE = 0x0123456789ABCDEF

class MaskedMemDestAbove15Vfixupimmsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x55, 0x48, 0x08, 0x00], "vfixupimmsd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 5 << 8, 8),
                    ([0x62, 0x23, 0xAD, 0x83, 0x55, 0x4C, 0x81, 0x08, 0x05], "vfixupimmsd", 25, ("m", 1, 8, 4, 64, False), 8, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x8D, 0x87, 0x55, 0x38, 0x0F], "vfixupimmsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8 | 15 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x55, 0x48, 0x02, 0xA5], "vfixupimmsd", 17, ("m", 0, None, 1, 16, False), 8, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x8D, 0x07, 0x55, 0x38, 0x0A], "vfixupimmsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x8A, 0x55, 0x48, 0x08, 0x00], "vfixupimmsd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x0A, 0x55, 0x48, 0x08, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x54), (4, 0x56), (4, 0x26),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: SRC_UPPER | 0x3FF8000000000000},
                                k={7: mask}, mem={0: (8, TABLE)})
                    m.step(dec(mod, [0x62, 0x63, 0x8D, p2, 0x55, 0x38, 0x00]))
                    if mask & 1: low = fixup(0x3FF8000000000000, TABLE, OLD & ((1 << 64) - 1))
                    elif zero: low = 0
                    else: low = OLD & ((1 << 64) - 1)
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x7FF8000000000000, 0xFFF8000000000000, 0x7FF8000000000001,
                        0xFFF8000000000001, 0x7FF4000000000000, 0xFFF4000000000000,
                        0x7FF0000000000001, 0xFFF0000000000001, 0x0000000000000000,
                        0x8000000000000000, 0x0000000000000001, 0x8000000000000001,
                        0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF, 0x0010000000000000,
                        0x8010000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
                        0x3FF8000000000000, 0xBFF8000000000000, 0x7FEFFFFFFFFFFFFF,
                        0xFFEFFFFFFFFFFFFF]
                tables = [TABLE, 0, 0x1111111111111111, 0x2222222222222222,
                          0x3333333333333333, 0x6666666666666666,
                          0xFFFFFFFFFFFFFFFF, 0xDEADBEEF89ABCDEF,
                          0x89ABCDEF00000000, 0xFEDCBA9876543210]
                for src1 in vals:
                    for table in tables:
                        for imm in [0, 0xA5, 0xFF]:
                            m = machine(mod, zmm={31: OLD, 30: SRC_UPPER | src1},
                                        k={7: 1}, mem={0: (8, table)})
                            m.step(dec(mod, [0x62, 0x63, 0x8D, 0x07, 0x55, 0x38, imm]))
                            self.assertEqual(m.zmm[31],
                                fixup(src1, table, OLD & ((1 << 64) - 1)) | UPPER,
                                (hex(src1), hex(table), imm))
                m = machine(mod, zmm={17: OLD, 5: SRC_UPPER | 0x7FF4000000000000},
                            k={2: 1}, mem={64: (8, TABLE)})
                m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x0A, 0x55, 0x48, 0x08, 0x0B]))
                self.assertEqual(m.zmm[17],
                    fixup(0x7FF4000000000000, TABLE, OLD & ((1 << 64) - 1)) | UPPER)
if __name__ == "__main__":
    unittest.main()
