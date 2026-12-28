import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcvtsi2sd xmm1, xmm2, eax (EVEX.LIG.F2.0F.W0
# 2A /r, native-verified; dest is ModRM reg, merge
# source xmm is EVEX.vvvv packed into cc, signed
# integer source is ModRM r/m GPR)
CASE = [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8]
# vcvtsi2sd xmm11, xmm12, r11d (high registers)
HIGH = [0x62, 0x51, 0x1F, 0x08, 0x2A, 0xDB]

# Native vectors: merge source bytes 78 56 34 12
# 11 22 33 44 55 66 77 88 99 aa bb cc (low to
# high); dest bits 127:64 come from the merge
# source upper qword (not the old dest preset
# and not the merge low qword) and the low qword
# is the exact double: 0 -> +0.0, 1 -> 1.0,
# -1 -> -1.0, 16777217 exact, 2147483647 and
# -2147483648 exact, 123456789 exact.  Only the
# low 32 GPR bits are read.  Flags preserved.
SRC1 = 0xccbbaa99887766554433221112345678
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
UPPER = SRC1 & ~0xFFFFFFFFFFFFFFFF
VECTORS = [(0, 0x0000000000000000),
           (1, 0x3FF0000000000000),
           (0xFFFFFFFF, 0xBFF0000000000000),
           (3, 0x4008000000000000),
           (16777217, 0x4170000010000000),
           (2147483647, 0x41DFFFFFFFC00000),
           (0x80000000, 0xC1E0000000000000),
           (123456789, 0x419D6F3454000000),
           (0xF8A432EB, 0xC19D6F3454000000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), ("r", 0), 2, 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtsi2sd", ("x", 11), ("r", 11), 12))
                # r8d source and merge source xmm0
                row = dec(mod, [0x62, 0xD1, 0x6F, 0x08, 0x2A, 0xC8])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("r", 8), 2))
                row = dec(mod, [0x62, 0xF1, 0x7F, 0x08, 0x2A, 0xC8])
                self.assertEqual(row.cc, 0)
                # L'L=01/10 (ignored natively, LIG)
                # and L'L=11 (native #UD), EVEX.b
                # register (ignored natively) and
                # EVEX.b memory (native #UD),
                # memory source (native-valid,
                # disp8 scaled by 4), z and aaa=1
                # (native #UD, no writemask),
                # EVEX.V'=0 (merge xmm18),
                # EVEX.R'=0 (dest xmm17), EVEX.X=0,
                # EVEX.W=1 (64-bit source), pp=F3
                # (native-valid separate variant),
                # pp=66/none (native #UD), m-mmmm
                # 0F38/00/0F3A, opcode 2B, reserved
                # EVEX bits incl. EVEX.U=0, and a
                # legacy 66 prefix or REX
                for raw in ([0x62, 0xF1, 0x6F, 0x28, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x48, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x68, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x18, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x18, 0x2A, 0x09],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0x09],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0x49, 0x02],
                            [0x62, 0xF1, 0x6F, 0x88, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x09, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x00, 0x2A, 0xC8],
                            [0x62, 0xE1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xB1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6D, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6C, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF2, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF0, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF3, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2B, 0xC8],
                            [0x62, 0xF5, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6B, 0x08, 0x2A, 0xC8],
                            [0x66, 0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x48, 0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, bits in VECTORS:
                    m = run(mod, CASE, {1: DEST, 2: SRC1},
                            regs={0: 0xDEADBEEF00000000 | value})
                    self.assertEqual(m.xmm[1], UPPER | bits)
                    self.assertEqual(m.xmm[2], SRC1)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC1},
                        regs={11: 0xF8A432EB})
                self.assertEqual(m.xmm[11],
                                 UPPER | 0xC19D6F3454000000)
            with self.subTest(mod=mod.__name__, op="r8d"):
                m = run(mod, [0x62, 0xD1, 0x6F, 0x08, 0x2A, 0xC8],
                        {1: DEST, 2: SRC1}, regs={8: 2147483647})
                self.assertEqual(m.xmm[1],
                                 UPPER | 0x41DFFFFFFFC00000)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = merge source xmm1, eax = 42
                m = run(mod, [0x62, 0xF1, 0x77, 0x08, 0x2A, 0xC8],
                        {1: DEST}, regs={0: 42})
                self.assertEqual(m.xmm[1],
                                 (DEST & ~0xFFFFFFFFFFFFFFFF) |
                                 0x4045000000000000)


if __name__ == "__main__":
    unittest.main()
