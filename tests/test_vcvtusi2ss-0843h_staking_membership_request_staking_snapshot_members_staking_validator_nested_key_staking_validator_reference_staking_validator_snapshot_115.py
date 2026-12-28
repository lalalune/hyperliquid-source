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


# vcvtusi2ss xmm1, xmm2, eax (EVEX.LIG.F3.0F.W0
# 7B /r, native-verified; dest is ModRM reg, merge
# source xmm is EVEX.vvvv packed into cc, unsigned
# integer source is ModRM r/m GPR)
CASE = [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8]
# vcvtusi2ss xmm11, xmm12, r11d (high registers)
HIGH = [0x62, 0x51, 0x1E, 0x08, 0x7B, 0xDB]

# Native vectors: merge source bytes 78 56 34 12
# 11 22 33 44 55 66 77 88 99 aa bb cc (low to
# high); dest bits 127:32 come from the merge
# source (not the old dest preset d0..d7 e0..e7)
# and the low dword is the converted float:
# 0 -> +0.0, 1 -> 1.0, 3 -> 3.0, 0xFFFFFFFF ->
# 2**32 (rounds up), 0x80000000 -> 2**31,
# 16777217 -> 16777216 (tie to even), 16777219
# and 16777221 -> 16777220, 123456789 ->
# 123456792.  Flags preserved natively.
SRC1 = 0xccbbaa99887766554433221112345678
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
UPPER = SRC1 & ~0xFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtusi2ss", ("x", 1), ("r", 0), 2, 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtusi2ss", ("x", 11), ("r", 11), 12))
                # r8d source (EVEX.B=0) and merge
                # source xmm0 (EVEX.vvvv=1111)
                row = dec(mod, [0x62, 0xD1, 0x6E, 0x08, 0x7B, 0xC8])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("r", 8), 2))
                row = dec(mod, [0x62, 0xF1, 0x7E, 0x08, 0x7B, 0xC8])
                self.assertEqual(row.cc, 0)
                # L'L=01/10 (native-valid, ignored)
                # and L'L=11 (native #UD), EVEX.b
                # register source (native-valid,
                # ignored) and memory source
                # (native #UD), z and aaa=1 merging
                # or zeroing (native #UD, no
                # writemask), EVEX.V'=0 (merge
                # source xmm18), EVEX.R'=0 (dest
                # xmm17), EVEX.X=0 register form
                # (native-valid), EVEX.W=1 (64-bit
                # source), pp F2 (vcvtusi2sd)/66/
                # none, m-mmmm 0F38/00/0F3A (native
                # #UD), opcode 7A/79, reserved EVEX
                # bits incl. EVEX.U=0, memory source
                # [rcx] and [rcx+8] disp8=2 scaled
                # by 4 (native-valid), and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6E, 0x28, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x48, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x68, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x18, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x18, 0x7B, 0x09],
                            [0x62, 0xF1, 0x6E, 0x88, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x09, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x89, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x00, 0x7B, 0xC8],
                            [0x62, 0xE1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xB1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0xEE, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6C, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF0, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF3, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x79, 0xC8],
                            [0x62, 0xF5, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6A, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0x09],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0x49, 0x02],
                            [0x66, 0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x48, 0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, bits in ((0, 0x00000000),
                                    (1, 0x3F800000),
                                    (3, 0x40400000),
                                    (0xFFFFFFFF, 0x4F800000),
                                    (0x80000000, 0x4F000000),
                                    (16777217, 0x4B800000),
                                    (16777219, 0x4B800002),
                                    (16777221, 0x4B800002),
                                    (123456789, 0x4CEB79A3)):
                    m = run(mod, CASE, {1: DEST, 2: SRC1},
                            regs={0: value})
                    self.assertEqual(m.xmm[1], UPPER | bits)
                    self.assertEqual(m.xmm[2], SRC1)
                # only the low 32 GPR bits are read
                m = run(mod, CASE, {1: DEST, 2: SRC1},
                        regs={0: 0xFFFFFFFF00000003})
                self.assertEqual(m.xmm[1], UPPER | 0x40400000)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC1},
                        regs={11: 3})
                self.assertEqual(m.xmm[11], UPPER | 0x40400000)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = merge source xmm1, eax = 3
                m = run(mod, [0x62, 0xF1, 0x76, 0x08, 0x7B, 0xC8],
                        {1: SRC1}, regs={0: 3})
                self.assertEqual(m.xmm[1], UPPER | 0x40400000)


if __name__ == "__main__":
    unittest.main()
